# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Unit and read-only safety audit tests for passive_inventory.py."""

from __future__ import annotations

import ast
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import passive_inventory as pi  # noqa: E402

# Deterministic 1024-bit test primes (unit test fixture only, never a real key).
_TEST_RSA_P = (
    0xF4E9AB40C59919B187CF4087CD3D58F0D49C9C8004A74EB60B73AA938E493CEA
    << 768
) | (
    0xBB489C18D4E1598E6DF3C37DEA7A409649A0EEA5C480DB9945D1FCCAF4D8C9FB
    << 512
) | (
    0xB70BA15FBC9C9A311DD98BEBA6DCE089245DE3940EF4C1CCEE84293E5B9C590C
    << 256
) | 0xF356FE400B56C9610919A6AB49F1D5B3A52C25F8C5D56FEB34C2E9A71BB2353F
_TEST_RSA_Q = (
    0xF0358D85E05870962C27AA099E88C41E3F3A9F58ECA74A889379B42C2E7F6EEB
    << 768
) | (
    0x64DF3044228C9FB84E1802B6E51417D871438755E5AE86238F713A0057B48145
    << 512
) | (
    0x4169D7D06E92ED75728861C7F1D35467ECC38E9E3EE3A4C633FD2D51C82E444B
    << 256
) | 0x029F957C0E37677E66E8F066B5BBF55AA703B015EE2D4EA6309809854BBFB14D
_TEST_RSA_E = 65537
_TEST_RSA_N = _TEST_RSA_P * _TEST_RSA_Q
_TEST_RSA_D = pow(_TEST_RSA_E, -1, (_TEST_RSA_P - 1) * (_TEST_RSA_Q - 1))


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + _der_len(len(raw)) + raw


def _make_rsa2048_spki_der(n: int = _TEST_RSA_N, e: int = _TEST_RSA_E) -> bytes:
    rsa_pub = _der_int(n) + _der_int(e)
    rsa_seq = b"\x30" + _der_len(len(rsa_pub)) + rsa_pub
    bit_str = b"\x03" + _der_len(len(rsa_seq) + 1) + b"\x00" + rsa_seq
    alg_id = bytes.fromhex("300d06092a864886f70d0101010500")
    body = alg_id + bit_str
    return b"\x30" + _der_len(len(body)) + body


def _rsa_sign_sha256(payload: bytes, n: int = _TEST_RSA_N, d: int = _TEST_RSA_D) -> bytes:
    k = (n.bit_length() + 7) // 8
    digest_info = pi.SHA256_DER_PREFIX + hashlib.sha256(payload).digest()
    ps_len = k - len(digest_info) - 3
    em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    sig_int = pow(int.from_bytes(em, "big"), d, n)
    return sig_int.to_bytes(k, "big")


def _make_elf64_with_symbol(symbol_name: str | None, payload: bytes) -> bytes:
    """Build a minimal valid ELF64 LE shared object with .rodata, .dynstr, and .dynsym."""
    ehdr_size = 64
    rodata_off = 64
    rodata_addr = 0x1000
    rodata_padded = payload + b"\x00" * ((8 - len(payload) % 8) % 8)

    if symbol_name is not None:
        dynstr = b"\x00" + symbol_name.encode("ascii") + b"\x00"
        name_idx = 1
    else:
        dynstr = b"\x00"
        name_idx = 0
    dynstr_off = rodata_off + len(rodata_padded)
    dynstr_padded = dynstr + b"\x00" * ((8 - len(dynstr) % 8) % 8)

    dynsym_off = dynstr_off + len(dynstr_padded)
    null_sym = b"\x00" * 24
    if symbol_name is not None:
        # st_name, st_info (STB_GLOBAL<<4 | STT_OBJECT), st_other, st_shndx=1 (.rodata), st_value, st_size
        sym = struct.pack("<IBBHQQ", name_idx, (1 << 4) | 1, 0, 1, rodata_addr, len(payload))
        dynsym = null_sym + sym
    else:
        dynsym = null_sym

    shoff = dynsym_off + len(dynsym)
    # 4 sections: NULL, .rodata (idx 1), .dynstr (idx 2), .dynsym (idx 3)
    sh_null = b"\x00" * 64
    sh_rodata = struct.pack("<IIQQQQIIQQ", 0, 1, 2, rodata_addr, rodata_off, len(payload), 0, 0, 8, 0)
    sh_dynstr = struct.pack("<IIQQQQIIQQ", 0, 3, 2, 0x2000, dynstr_off, len(dynstr), 0, 0, 1, 0)
    sh_dynsym = struct.pack("<IIQQQQIIQQ", 0, 11, 2, 0x3000, dynsym_off, len(dynsym), 2, 1, 8, 24)

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,       # ET_DYN
        62,      # EM_X86_64
        1,       # EV_CURRENT
        0,       # e_entry
        0,       # e_phoff
        shoff,   # e_shoff
        0,       # e_flags
        ehdr_size,
        56,      # e_phentsize
        0,       # e_phnum
        64,      # e_shentsize
        4,       # e_shnum
        0,       # e_shstrndx
    )
    return ehdr + rodata_padded + dynstr_padded + dynsym + sh_null + sh_rodata + sh_dynstr + sh_dynsym


def _make_gnu_build_id_note(digest: bytes) -> bytes:
    name = b"GNU\x00"
    pad_desc = digest + b"\x00" * ((4 - len(digest) % 4) % 4)
    return struct.pack("<III", len(name), len(digest), 3) + name + pad_desc


def _pack_media_device_info(driver: str, model: str, serial: str = "", bus_info: str = "PCI:0000:00:14.3") -> bytes:
    buf = bytearray(256)
    buf[0 : len(driver)] = driver.encode("ascii")
    buf[16 : 16 + len(model)] = model.encode("ascii")
    buf[48 : 48 + len(serial)] = serial.encode("ascii")
    buf[88 : 88 + len(bus_info)] = bus_info.encode("ascii")
    struct.pack_into("<III", buf, 120, 0x00070305, 0, 0x00070305)
    return bytes(buf)


def _pack_entity(ent_id: int, name: str, func: int, flags: int = 0) -> bytes:
    buf = bytearray(96)
    struct.pack_into("<I", buf, 0, ent_id)
    buf[4 : 4 + len(name)] = name.encode("ascii")
    struct.pack_into("<II", buf, 68, func, flags)
    return bytes(buf)


def _pack_interface(intf_id: int, intf_type: int, major: int, minor: int) -> bytes:
    buf = bytearray(112)
    struct.pack_into("<III", buf, 0, intf_id, intf_type, 0)
    struct.pack_into("<II", buf, 48, major, minor)
    return bytes(buf)


def _pack_pad(pad_id: int, entity_id: int, flags: int, index: int) -> bytes:
    buf = bytearray(32)
    struct.pack_into("<IIII", buf, 0, pad_id, entity_id, flags, index)
    return bytes(buf)


def _pack_link(link_id: int, source_id: int, sink_id: int, flags: int) -> bytes:
    buf = bytearray(40)
    struct.pack_into("<IIII", buf, 0, link_id, source_id, sink_id, flags)
    return bytes(buf)


def _pack_ipa_module_info_v08(api_ver: int, pipeline_ver: int, name: str) -> bytes:
    """Pack libcamera v0.8.0+ struct IPAModuleInfo (264 bytes: int + u32 + char[256])."""
    buf = bytearray(264)
    struct.pack_into("<iI", buf, 0, api_ver, pipeline_ver)
    buf[8 : 8 + len(name)] = name.encode("ascii")
    return bytes(buf)


def _pack_ipa_module_info_v07(api_ver: int, pipeline_ver: int, pipeline: str, name: str) -> bytes:
    """Pack libcamera <= v0.7 struct IPAModuleInfo (520 bytes: int + u32 + char[256] + char[256])."""
    buf = bytearray(520)
    struct.pack_into("<iI", buf, 0, api_ver, pipeline_ver)
    buf[8 : 8 + len(pipeline)] = pipeline.encode("ascii")
    buf[264 : 264 + len(name)] = name.encode("ascii")
    return bytes(buf)


class StaticReadOnlyAuditTests(unittest.TestCase):
    """Static and runtime audits proving passive_inventory.py cannot write or mutate."""

    def test_ast_contains_zero_write_or_mutating_calls(self):
        source = (HERE / "passive_inventory.py").read_text(encoding="utf-8")
        tree = ast.parse(source)

        forbidden_attrs = {
            "O_RDWR", "O_WRONLY", "O_CREAT", "O_TRUNC", "O_APPEND",
            "write_text", "write_bytes", "mkdir", "unlink", "rename", "replace", "chmod",
            "CDLL", "LoadLibrary", "dlopen",
        }
        forbidden_names = {
            "MEDIA_IOC_SETUP_LINK", "VIDIOC_S_FMT", "VIDIOC_TRY_FMT", "VIDIOC_S_CTRL",
            "VIDIOC_S_EXT_CTRLS", "VIDIOC_SUBDEV_S_FMT", "VIDIOC_REQBUFS",
            "VIDIOC_QBUF", "VIDIOC_DQBUF", "VIDIOC_STREAMON", "VIDIOC_STREAMOFF",
        }
        forbidden_imports = {"subprocess", "libcamera", "shutil"}

        # Track enclosing function for every node to enforce that fcntl.ioctl is ONLY
        # called inside _ioctl_readonly.
        parent_map: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parent_map[child] = parent

        def _enclosing_func(node: ast.AST) -> str | None:
            cur = parent_map.get(node)
            while cur is not None:
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    return cur.name
                cur = parent_map.get(cur)
            return None

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, forbidden_attrs, f"forbidden attribute {node.attr}")
            elif isinstance(node, ast.Name):
                self.assertNotIn(node.id, forbidden_names, f"forbidden symbol {node.id}")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    self.assertNotEqual(node.func.id, "open", "builtin open() forbidden; use _open_readonly")
                    self.assertNotEqual(node.func.id, "ioctl", "direct ioctl() forbidden; use _ioctl_readonly")
                elif isinstance(node.func, ast.Attribute):
                    if node.func.attr == "open":
                        # Only os.open inside _open_readonly/_open_root_fd with strictly read-only flag constants is permitted.
                        self.assertIn(_enclosing_func(node), {"_open_readonly", "_open_root_fd"})
                        self.assertIsInstance(node.func.value, ast.Name)
                        self.assertEqual(node.func.value.id, "os")
                        self.assertEqual(len(node.args), 2)
                        self.assertIsInstance(node.args[1], ast.Name)
                        allowed_flag_consts = {
                            "READONLY_OPEN_FLAGS",
                            "READONLY_DIR_OPEN_FLAGS",
                            "READONLY_DIR_NOFOLLOW_OPEN_FLAGS",
                            "READONLY_NOFOLLOW_OPEN_FLAGS",
                        }
                        self.assertIn(node.args[1].id, allowed_flag_consts)
                        flag_val = getattr(pi, node.args[1].id)
                        self.assertEqual(flag_val & os.O_ACCMODE, os.O_RDONLY)
                        self.assertEqual(
                            flag_val & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND),
                            0,
                        )
                        required_flags = os.O_NONBLOCK | os.O_CLOEXEC
                        self.assertEqual(flag_val & required_flags, required_flags)
                    if node.func.attr == "ioctl":
                        self.assertEqual(
                            _enclosing_func(node),
                            "_ioctl_readonly",
                            "fcntl.ioctl may only be called inside _ioctl_readonly",
                        )
                    if node.func.attr == "write":
                        # Only sys.stdout.write is allowed.
                        self.assertIsInstance(node.func.value, ast.Attribute)
                        self.assertEqual(node.func.value.attr, "stdout")

        self.assertEqual(pi.READONLY_OPEN_FLAGS & (os.O_RDWR | os.O_WRONLY | os.O_CREAT | os.O_TRUNC), 0)

    def test_ioctl_wrapper_rejects_every_mutating_ioctl(self):
        mutating = (
            0xC0347C03,  # MEDIA_IOC_SETUP_LINK
            0xC008561C,  # VIDIOC_S_CTRL
            0xC0205648,  # VIDIOC_S_EXT_CTRLS
            0xC0D05605,  # VIDIOC_S_FMT
            0xC0D05640,  # VIDIOC_TRY_FMT
            0xC0145608,  # VIDIOC_REQBUFS
            0x40045612,  # VIDIOC_STREAMON
            0x40045613,  # VIDIOC_STREAMOFF
            0xC058560F,  # VIDIOC_QBUF
            0xC0585611,  # VIDIOC_DQBUF
        )
        with mock.patch.object(pi.fcntl, "ioctl", return_value=0) as mock_ioctl:
            for req in mutating:
                with self.assertRaises(PermissionError):
                    pi._ioctl_readonly(7, req, bytearray(256))
            mock_ioctl.assert_not_called()

            for req in sorted(pi.ALLOWED_READONLY_IOCTLS):
                buf = bytearray(64)
                rc = pi._ioctl_readonly(7, req, buf)
                self.assertEqual(rc, 0)
                mock_ioctl.assert_called_with(7, req, buf, True)
            self.assertEqual(mock_ioctl.call_count, len(pi.ALLOWED_READONLY_IOCTLS))


class SyntheticPassiveInventoryTests(unittest.TestCase):
    """End-to-end synthetic sysfs/procfs/media/V4L2/ELF tests."""

    def _build_synthetic_book2_root(self, root: Path, *, tamper_sig: bool = False, missing_sig: bool = False,
                                    stripped_pubkey: bool = False, ipa_v08: bool = True) -> dict[str, bytes]:
        # DMI allowlist + forbidden PII sentinels.
        dmi = root / "sys/class/dmi/id"
        dmi.mkdir(parents=True)
        (dmi / "sys_vendor").write_text("Microsoft Corporation\n", encoding="utf-8")
        (dmi / "product_name").write_text("Surface Book 2\n", encoding="utf-8")
        (dmi / "product_sku").write_text("Surface_Book_1832\n", encoding="utf-8")
        (dmi / "bios_version").write_text("394.779.768\n", encoding="utf-8")
        # Forbidden PII files that MUST NEVER be opened or emitted.
        (dmi / "product_serial").write_text("SECRET-SERIAL-999999\n", encoding="utf-8")
        (dmi / "product_uuid").write_text("12345678-1234-5678-1234-567812345678\n", encoding="utf-8")
        (dmi / "board_serial").write_text("BOARD-SECRET-888888\n", encoding="utf-8")
        (dmi / "chassis_asset_tag").write_text("CORP-TAG-777\n", encoding="utf-8")

        # Kernel posture + ELF build-ID note.
        (root / "proc/sys/kernel").mkdir(parents=True)
        (root / "proc/sys/kernel/osrelease").write_text("7.3.5-arch1-1-surface\n", encoding="utf-8")
        (root / "proc/version").write_text(
            "Linux version 7.3.5-arch1-1-surface (alice@secret-laptop) (gcc 15.2.0) #1 SMP\n",
            encoding="utf-8",
        )
        (root / "proc/sys/kernel/tainted").write_text("12288\n", encoding="utf-8")
        (root / "sys/kernel/security").mkdir(parents=True)
        (root / "sys/kernel/security/lockdown").write_text("[none] integrity confidentiality\n", encoding="utf-8")
        (root / "sys/module/module/parameters").mkdir(parents=True)
        (root / "sys/module/module/parameters/sig_enforce").write_text("N\n", encoding="utf-8")
        (root / "sys/kernel/notes").write_bytes(_make_gnu_build_id_note(bytes.fromhex("aabbccddeeff00112233445566778899aabbccdd")))

        # Loaded modules.
        for mod, taint in (("ipu3_cio2", ""), ("ipu3_imgu", "C"), ("ov7251", "OE"), ("dw9719", "")):
            mdir = root / "sys/module" / mod
            (mdir / "notes").mkdir(parents=True)
            (mdir / "parameters").mkdir(parents=True)
            (mdir / "srcversion").write_text(f"SRCVER_{mod.upper()}\n", encoding="utf-8")
            (mdir / "taint").write_text(f"{taint}\n", encoding="utf-8")
            (mdir / "initstate").write_text("live\n", encoding="utf-8")
            (mdir / "notes/.note.gnu.build-id").write_bytes(
                _make_gnu_build_id_note(hashlib.sha256(mod.encode()).digest()[:20])
            )
            (mdir / "parameters/debug").write_text("0\n", encoding="utf-8")

        # ACPI / I2C / discrete INT3472 / regulator-dummy / privacy LEDs / TPM.
        for acpi_name, hid, path_str in (
            ("INT33BE:00", "INT33BE", r"\_SB.PCI0.I2C2.CAMF"),
            ("INT347A:00", "INT347A", r"\_SB.PCI0.I2C3.CAMR"),
            ("INT347E:00", "INT347E", r"\_SB.PCI0.I2C3.CAM3"),
            ("INT3472:00", "INT3472", r"\_SB.PCI0.SKC0"),
            ("MSFT0101:00", "MSFT0101", r"\_SB.TPM"),
        ):
            adir = root / "sys/bus/acpi/devices" / acpi_name
            adir.mkdir(parents=True)
            (adir / "hid").write_text(f"{hid}\n", encoding="utf-8")
            (adir / "path").write_text(f"{path_str}\n", encoding="utf-8")
            (adir / "status").write_text("15\n", encoding="utf-8")

        for dev_name, drv_name, panel in (
            ("i2c-INT33BE:00", "ov5693", "FRONT"),
            ("i2c-INT347A:00", "ov8865", "BACK"),
            ("i2c-INT347A:00-VCM", "dw9719", None),
            ("i2c-INT347E:00", "ov7251", "FRONT"),
        ):
            idir = root / "sys/bus/i2c/devices" / dev_name
            (idir / "power").mkdir(parents=True)
            (idir / "name").write_text(f"{drv_name}\n", encoding="utf-8")
            (idir / "power/runtime_status").write_text("suspended\n", encoding="utf-8")
            (idir / "power/autosuspend_delay_ms").write_text("1000\n", encoding="utf-8")
            if panel:
                (idir / "physical_location").mkdir()
                (idir / "physical_location/panel").write_text(f"{panel}\n", encoding="utf-8")
            if dev_name == "i2c-INT347A:00-VCM":
                (idir / "supplier:i2c:i2c-INT347A:00").mkdir()

        disc_drv = root / "sys/bus/platform/drivers/int3472-discrete"
        disc_drv.mkdir(parents=True)
        for idx in range(3):
            os.symlink(f"/sys/devices/platform/INT3472:0{idx}", disc_drv / f"INT3472:0{idx}")
        (root / "sys/bus/i2c/drivers/int3472-tps68470").mkdir(parents=True)

        reg0 = root / "sys/class/regulator/regulator.0"
        reg0.mkdir(parents=True)
        (reg0 / "name").write_text("regulator-dummy\n", encoding="utf-8")
        (reg0 / "state").write_text("enabled\n", encoding="utf-8")
        os.symlink("/sys/bus/i2c/devices/i2c-INT347E:00", reg0 / "i2c-INT347E:00-vdda")

        led = root / "sys/class/leds/INT33BE_00::privacy_led"
        led.mkdir(parents=True)
        (led / "brightness").write_text("0\n", encoding="utf-8")
        (led / "max_brightness").write_text("1\n", encoding="utf-8")

        tpm0 = root / "sys/class/tpm/tpm0"
        tpm0.mkdir(parents=True)
        (tpm0 / "tpm_version_major").write_text("2\n", encoding="utf-8")

        # Media bus + /sys/dev/char uevents + fake /dev files.
        media0 = root / "sys/bus/media/devices/media0"
        media0.mkdir(parents=True)
        (media0 / "dev").write_text("250:0\n", encoding="utf-8")
        (media0 / "model").write_text("Intel IPU3 CIO2\n", encoding="utf-8")
        (root / "dev").mkdir(parents=True)
        (root / "dev/media0").write_bytes(b"")

        dev_nodes = (
            (81, 0, "video0"),
            (81, 1, "v4l-subdev0"),  # ipu3-csi2 0
            (81, 2, "v4l-subdev1"),  # ov5693 5-0036
            (81, 3, "v4l-subdev2"),  # ov8865 6-0010
            (81, 4, "v4l-subdev3"),  # dw9719 6-000c (MUST NEVER BE OPENED!)
            (81, 5, "v4l-subdev4"),  # ov7251 6-0060
        )
        for maj, minor, devname in dev_nodes:
            cdir = root / f"sys/dev/char/{maj}:{minor}"
            cdir.mkdir(parents=True)
            (cdir / "uevent").write_text(f"MAJOR={maj}\nMINOR={minor}\nDEVNAME={devname}\n", encoding="utf-8")
            (root / "dev" / devname).write_bytes(b"")

        # libcamera.so.0.8.0 + ipa_ipu3.so + ipa_ipu3.so.sign + proxy.
        spki_der = _make_rsa2048_spki_der()
        self.assertEqual(len(spki_der), pi.RSA2048_SPKI_LEN)
        self.assertTrue(spki_der.startswith(pi.RSA2048_SPKI_PREFIX))

        lib_dir = root / "usr/lib"
        ipa_dir = lib_dir / "libcamera/ipa"
        ipa_dir.mkdir(parents=True)
        libcam_elf = _make_elf64_with_symbol(None if stripped_pubkey else pi.LIBCAMERA_PUBKEY_SYMBOL, spki_der)
        (lib_dir / "libcamera.so.0.8.0").write_bytes(libcam_elf)

        ipa_info = (
            _pack_ipa_module_info_v08(1, 1, "ipu3")
            if ipa_v08
            else _pack_ipa_module_info_v07(1, 1, "ipu3", "ipu3")
        )
        ipa_elf = _make_elf64_with_symbol("ipaModuleInfo", ipa_info)
        (ipa_dir / "ipa_ipu3.so").write_bytes(ipa_elf)
        sig = bytearray(_rsa_sign_sha256(ipa_elf))
        if tamper_sig:
            sig[-1] ^= 0x01
        if not missing_sig:
            (ipa_dir / "ipa_ipu3.so.sign").write_bytes(bytes(sig))
        default_proxy = lib_dir / "libcamera/ipu3_ipa_proxy"
        default_proxy.write_bytes(b"\x7fELF-default-proxy")
        os.chmod(default_proxy, 0o755)
        ipa_cfg_dir = root / "usr/share/libcamera/ipa/ipu3"
        ipa_cfg_dir.mkdir(parents=True)
        (ipa_cfg_dir / "uncalibrated.yaml").write_text("version: 1\nalgorithms: []\n", encoding="utf-8")

        return {"spki_der": spki_der, "ipa_elf": ipa_elf}

    def _make_fake_media_harness(self, root: Path, *, enospc_once: bool = False):
        opened_paths: list[str] = []
        seen_ioctls: list[int] = []
        fd_to_name: dict[int, str] = {}
        state = {"enospc_done": False}

        entities_bytes = b"".join([
            _pack_entity(1, "ipu3-cio2 0", pi.MEDIA_ENT_F_IO_V4L),
            _pack_entity(2, "ipu3-csi2 0", pi.MEDIA_ENT_F_VID_IF_BRIDGE),
            _pack_entity(3, "ov5693 5-0036", pi.MEDIA_ENT_F_CAM_SENSOR),
            _pack_entity(4, "ov8865 6-0010", pi.MEDIA_ENT_F_CAM_SENSOR),
            _pack_entity(5, "dw9719 6-000c", pi.MEDIA_ENT_F_LENS),
            _pack_entity(6, "ov7251 6-0060", pi.MEDIA_ENT_F_CAM_SENSOR),
        ])
        interfaces_bytes = b"".join([
            _pack_interface(0x3000001, pi.MEDIA_INTF_T_V4L_VIDEO, 81, 0),
            _pack_interface(0x3000002, pi.MEDIA_INTF_T_V4L_SUBDEV, 81, 1),
            _pack_interface(0x3000003, pi.MEDIA_INTF_T_V4L_SUBDEV, 81, 2),
            _pack_interface(0x3000004, pi.MEDIA_INTF_T_V4L_SUBDEV, 81, 3),
            _pack_interface(0x3000005, pi.MEDIA_INTF_T_V4L_SUBDEV, 81, 4),  # dw9719!
            _pack_interface(0x3000006, pi.MEDIA_INTF_T_V4L_SUBDEV, 81, 5),  # ov7251
        ])
        pads_bytes = b"".join([
            _pack_pad(0x1000001, 1, pi.MEDIA_PAD_FL_SINK | pi.MEDIA_PAD_FL_MUST_CONNECT, 0),
            _pack_pad(0x1000002, 2, pi.MEDIA_PAD_FL_SINK | pi.MEDIA_PAD_FL_MUST_CONNECT, 0),
            _pack_pad(0x1000003, 2, pi.MEDIA_PAD_FL_SOURCE, 1),
            _pack_pad(0x1000004, 3, pi.MEDIA_PAD_FL_SOURCE, 0),
            _pack_pad(0x1000005, 4, pi.MEDIA_PAD_FL_SOURCE, 0),
            _pack_pad(0x1000006, 6, pi.MEDIA_PAD_FL_SOURCE, 0),
        ])
        links_bytes = b"".join([
            _pack_link(0x2000001, 0x3000001, 1, pi.MEDIA_LNK_FL_INTERFACE_LINK | pi.MEDIA_LNK_FL_ENABLED | pi.MEDIA_LNK_FL_IMMUTABLE),
            _pack_link(0x2000002, 0x3000002, 2, pi.MEDIA_LNK_FL_INTERFACE_LINK | pi.MEDIA_LNK_FL_ENABLED | pi.MEDIA_LNK_FL_IMMUTABLE),
            _pack_link(0x2000003, 0x3000003, 3, pi.MEDIA_LNK_FL_INTERFACE_LINK | pi.MEDIA_LNK_FL_ENABLED | pi.MEDIA_LNK_FL_IMMUTABLE),
            _pack_link(0x2000004, 0x3000004, 4, pi.MEDIA_LNK_FL_INTERFACE_LINK | pi.MEDIA_LNK_FL_ENABLED | pi.MEDIA_LNK_FL_IMMUTABLE),
            _pack_link(0x2000005, 0x3000005, 5, pi.MEDIA_LNK_FL_INTERFACE_LINK | pi.MEDIA_LNK_FL_ENABLED | pi.MEDIA_LNK_FL_IMMUTABLE),
            _pack_link(0x2000006, 0x3000006, 6, pi.MEDIA_LNK_FL_INTERFACE_LINK | pi.MEDIA_LNK_FL_ENABLED | pi.MEDIA_LNK_FL_IMMUTABLE),
            # Data link with MEDIA_LNK_FL_DYNAMIC (0x4): MUST decode as DATA_LINK, NOT ancillary!
            _pack_link(0x2000010, 0x1000005, 0x1000002, pi.MEDIA_LNK_FL_DYNAMIC),
            _pack_link(0x2000011, 0x1000003, 0x1000001, pi.MEDIA_LNK_FL_ENABLED | pi.MEDIA_LNK_FL_IMMUTABLE),
            # Ancillary link (0x20000003): entity 4 (ov8865) -> entity 5 (dw9719)!
            _pack_link(
                0x2000012,
                4,
                5,
                pi.MEDIA_LNK_FL_ANCILLARY_LINK | pi.MEDIA_LNK_FL_IMMUTABLE | pi.MEDIA_LNK_FL_ENABLED,
            ),
        ])

        def fake_open(path: Path) -> int:
            opened_paths.append(path.name)
            fd = os.open(os.fspath(path), pi.READONLY_OPEN_FLAGS)
            fd_to_name[fd] = path.name
            return fd

        def fake_ioctl(fd: int, req: int, buf: bytearray) -> int:
            if req not in pi.ALLOWED_READONLY_IOCTLS:
                raise PermissionError(f"forbidden ioctl 0x{req:x}")
            seen_ioctls.append(req)
            node = fd_to_name[fd]
            if node == "media0":
                if req == pi.MEDIA_IOC_DEVICE_INFO:
                    buf[:] = _pack_media_device_info("ipu3-cio2", "Intel IPU3 CIO2", serial="MEDIA-SERIAL-SECRET")
                    return 0
                if req == pi.MEDIA_IOC_G_TOPOLOGY:
                    _, num_e, _, ptr_e, num_i, _, ptr_i, num_p, _, ptr_p, num_l, _, ptr_l = struct.unpack("<QIIQIIQIIQIIQ", buf)
                    if ptr_e == 0 and ptr_i == 0 and ptr_p == 0 and ptr_l == 0:
                        struct.pack_into("<QIIQIIQIIQIIQ", buf, 0, 7, 6, 0, 0, 6, 0, 0, 6, 0, 0, 9, 0, 0)
                        return 0
                    if enospc_once and not state["enospc_done"]:
                        state["enospc_done"] = True
                        raise OSError(errno.ENOSPC, "topology grew")
                    ctypes.memmove(ptr_e, entities_bytes, len(entities_bytes))
                    ctypes.memmove(ptr_i, interfaces_bytes, len(interfaces_bytes))
                    ctypes.memmove(ptr_p, pads_bytes, len(pads_bytes))
                    ctypes.memmove(ptr_l, links_bytes, len(links_bytes))
                    struct.pack_into("<QIIQIIQIIQIIQ", buf, 0, 7, 6, 0, ptr_e, 6, 0, ptr_i, 6, 0, ptr_p, 9, 0, ptr_l)
                    return 0
            elif node == "video0" and req == pi.VIDIOC_QUERYCAP:
                buf[0:9] = b"ipu3-cio2"
                buf[16:31] = b"Intel IPU3 CIO2"
                buf[48:64] = b"PCI:0000:00:14.3"
                struct.pack_into("<III", buf, 80, 0x00070305, 0x84201000, 0x04201000)
                return 0
            elif node == "v4l-subdev4":  # ov7251 6-0060
                cid = struct.unpack_from("<I", buf, 0)[0]
                if req == pi.VIDIOC_QUERY_EXT_CTRL:
                    if cid == pi.V4L2_CID_FLASH_STROBE_OE:
                        struct.pack_into("<II", buf, 0, cid, 2)
                        buf[8:28] = b"Strobe Output Enable"
                        struct.pack_into("<qqQqI", buf, 40, 0, 1, 1, 0, 0)
                        return 0
                    if cid == pi.V4L2_CID_ANALOGUE_GAIN:
                        struct.pack_into("<II", buf, 0, cid, 1)
                        buf[8:21] = b"Analogue Gain"
                        struct.pack_into("<qqQqI", buf, 40, 16, 1023, 1, 16, 0)
                        return 0
                    raise OSError(errno.EINVAL, "unsupported control")
                if req == pi.VIDIOC_G_CTRL:
                    val = 0 if cid == pi.V4L2_CID_FLASH_STROBE_OE else 16
                    struct.pack_into("<Ii", buf, 0, cid, val)
                    return 0
            elif node == "v4l-subdev1":  # ov5693 5-0036: test ENOTTY fallback to VIDIOC_QUERYCTRL
                cid = struct.unpack_from("<I", buf, 0)[0]
                if req == pi.VIDIOC_QUERY_EXT_CTRL:
                    raise OSError(errno.ENOTTY, "use legacy QUERYCTRL")
                if req == pi.VIDIOC_QUERYCTRL:
                    if cid == pi.V4L2_CID_CAMERA_SENSOR_ROTATION:
                        struct.pack_into("<II", buf, 0, cid, 1)
                        buf[8:31] = b"Camera Sensor Rotation\x00"
                        struct.pack_into("<iiiiI", buf, 40, 0, 360, 1, 180, 0x0004)
                        return 0
                    raise OSError(errno.EINVAL, "unsupported control")
                if req == pi.VIDIOC_G_CTRL:
                    struct.pack_into("<Ii", buf, 0, cid, 180)
                    return 0
            elif node == "v4l-subdev2":  # ov8865 6-0010
                raise OSError(errno.EINVAL, "unsupported control")
            raise OSError(errno.ENOTTY, f"unexpected ioctl 0x{req:x} on {node}")

        return fake_open, fake_ioctl, opened_paths, seen_ioctls

    def test_full_synthetic_book2_inventory_passes_and_never_opens_dw9719(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root)
            fake_open, fake_ioctl, opened_paths, seen_ioctls = self._make_fake_media_harness(root, enospc_once=True)

            report = pi.collect_inventory(
                root=root,
                env={"HOME": "/home/alice", "USER": "alice"},
                open_fn=fake_open,
                ioctl_fn=fake_ioctl,
                verify_chr=False,
                forbidden_literals=("secret-laptop", "alice", "/home/alice"),
            )

            # DMI allowlist populated; zero PII leaked.
            self.assertEqual(report["dmi"]["fields"]["product_sku"], "Surface_Book_1832")
            self.assertEqual(report["dmi"]["fields"]["bios_version"], "394.779.768")
            serialized = pi.format_inventory_json(report)
            for secret in ("SECRET-SERIAL-999999", "12345678-1234-5678-1234-567812345678",
                           "BOARD-SECRET-888888", "CORP-TAG-777", "MEDIA-SERIAL-SECRET",
                           "secret-laptop", "alice"):
                self.assertNotIn(secret, serialized)
            self.assertIn("(<builder-redacted>)", report["kernel"]["version"])
            self.assertEqual(report["kernel"]["kernel_build_id"], "aabbccddeeff00112233445566778899aabbccdd")

            # Loaded modules + build-ID.
            self.assertTrue(report["modules"]["ov7251"]["loaded"])
            self.assertEqual(report["modules"]["ov7251"]["taint"], "OE")
            self.assertEqual(len(report["modules"]["ov7251"]["build_id"]), 40)

            # Discrete INT3472 bound, TPS68470 empty, regulator-dummy has OV7251 consumer.
            self.assertEqual(
                report["acpi_i2c_power"]["int3472_bindings"]["int3472_discrete_devices"],
                ["INT3472:00", "INT3472:01", "INT3472:02"],
            )
            self.assertEqual(report["acpi_i2c_power"]["int3472_bindings"]["int3472_tps68470_devices"], [])
            self.assertEqual(
                report["acpi_i2c_power"]["regulators"]["regulator.0"]["camera_consumers"],
                ["i2c-INT347E:00-vdda"],
            )
            self.assertEqual(report["acpi_i2c_power"]["tpm_devices"]["tpm0"]["tpm_version_major"], "2")

            # CRITICAL: dw9719 (v4l-subdev3) MUST NEVER BE OPENED; ipu3-csi2 (v4l-subdev0) skipped too!
            self.assertNotIn("v4l-subdev3", opened_paths)
            self.assertNotIn("v4l-subdev0", opened_paths)
            self.assertIn("v4l-subdev4", opened_paths)  # ov7251
            self.assertIn("v4l-subdev1", opened_paths)  # ov5693
            self.assertTrue(all(req in pi.ALLOWED_READONLY_IOCTLS for req in seen_ioctls))

            skipped = {s["entity"]: s["reason"] for s in report["media_v4l2"]["skipped_subdevs"]}
            self.assertEqual(skipped["dw9719 6-000c"], "pm_resume_hazard_lens_never_opened")
            self.assertEqual(skipped["ipu3-csi2 0"], "non_sensor_subdev_not_opened")

            # Media topology decoded ancillary link (0x20000003) by entity ID and kept 0x4 as DATA_LINK!
            topo = report["media_v4l2"]["media_devices"][0]["topology"]
            self.assertTrue(topo["serial_present"])
            self.assertEqual(len(topo["ancillary_links"]), 1)
            anc = topo["ancillary_links"][0]
            self.assertEqual(anc["primary_entity"], "ov8865 6-0010")
            self.assertEqual(anc["ancillary_entity"], "dw9719 6-000c")
            self.assertEqual(anc["ancillary_function"], "0x20003")
            self.assertEqual(anc["flags"], "0x20000003")
            self.assertTrue(anc["enabled"] and anc["immutable"])

            dyn_links = [l for l in topo["data_links"] if l["dynamic"]]
            self.assertEqual(len(dyn_links), 1)
            self.assertEqual(dyn_links[0]["flags"], "0x4")

            # Sensor controls decoded (both EXT and QUERYCTRL fallback).
            ov7251_ctrls = report["media_v4l2"]["sensor_controls"]["ov7251 6-0060"]
            self.assertTrue(ov7251_ctrls["V4L2_CID_FLASH_STROBE_OE"]["present"])
            self.assertEqual(ov7251_ctrls["V4L2_CID_FLASH_STROBE_OE"]["current_value"], 0)
            self.assertTrue(ov7251_ctrls["V4L2_CID_ANALOGUE_GAIN"]["present"])
            self.assertFalse(ov7251_ctrls["V4L2_CID_GAIN"]["present"])

            ov5693_ctrls = report["media_v4l2"]["sensor_controls"]["ov5693 5-0036"]
            self.assertEqual(ov5693_ctrls["V4L2_CID_CAMERA_SENSOR_ROTATION"]["query_ioctl"], "VIDIOC_QUERYCTRL")
            self.assertEqual(ov5693_ctrls["V4L2_CID_CAMERA_SENSOR_ROTATION"]["current_value"], 180)

            # libcamera pure-file RSA-2048 signature verification -> threaded (v0.8.0 264-byte IPAModuleInfo).
            lc = report["libcamera"]
            self.assertEqual(lc["predicted_ipa_mode"], "threaded")
            self.assertEqual(lc["pubkey_source"], "dynsym")
            self.assertTrue(lc["ipa_ipu3"]["signature_valid"])
            self.assertEqual(lc["ipa_ipu3"]["module_info"]["layout"], "v0.8_264b")
            self.assertIsNone(lc["ipa_ipu3"]["module_info"]["pipeline_name"])
            self.assertEqual(lc["ipa_ipu3"]["module_info"]["name"], "ipu3")

            # Deterministic JSON serialization.
            self.assertEqual(serialized, pi.format_inventory_json(report))
            self.assertEqual(json.loads(serialized)["schema"], pi.SCHEMA_VERSION)

    def test_libcamera_isolation_cases_and_rodata_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root, stripped_pubkey=True)
            lc = pi.collect_libcamera_posture(root, env={"LIBCAMERA_IPA_FORCE_ISOLATION": ""})
            self.assertEqual(lc["pubkey_source"], "rodata_der_scan")
            self.assertTrue(lc["ipa_ipu3"]["signature_valid"])
            self.assertEqual(lc["predicted_ipa_mode"], "threaded")

            # Any non-empty LIBCAMERA_IPA_FORCE_ISOLATION (even "0") forces isolation!
            lc_zero = pi.collect_libcamera_posture(root, env={"LIBCAMERA_IPA_FORCE_ISOLATION": "0"})
            self.assertTrue(lc_zero["force_isolation"])
            self.assertEqual(lc_zero["predicted_ipa_mode"], "isolated")

            # YAML configuration (exact version: 1) force_isolation: true and pipelines_match_list detection!
            cfg = root / "etc/libcamera/configuration.yaml"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(
                "version: 1\nconfiguration:\n  pipelines_match_list: ipu3\n  ipa:\n    force_isolation: true\n",
                encoding="utf-8",
            )
            lc_yaml = pi.collect_libcamera_posture(root, env={})
            self.assertTrue(lc_yaml["active_configuration"]["version_valid"])
            self.assertTrue(lc_yaml["force_isolation"])
            self.assertTrue(lc_yaml["active_configuration"]["mentions_pipelines_match_list"])
            self.assertEqual(lc_yaml["predicted_ipa_mode"], "isolated")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root, tamper_sig=True)
            lc_bad = pi.collect_libcamera_posture(root, env={})
            self.assertFalse(lc_bad["ipa_ipu3"]["signature_valid"])
            self.assertEqual(lc_bad["predicted_ipa_mode"], "isolated")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root, missing_sig=True)
            lc_nosig = pi.collect_libcamera_posture(root, env={})
            self.assertFalse(lc_nosig["ipa_ipu3"]["sign_present"])
            self.assertEqual(lc_nosig["predicted_ipa_mode"], "isolated")

    def test_unreadable_module_parameter_recorded_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pdir = root / "sys/module/ov7251/parameters"
            pdir.mkdir(parents=True)
            secret_param = pdir / "restricted"
            secret_param.write_text("1\n", encoding="utf-8")
            os.chmod(secret_param, 0o000)
            try:
                mods = pi.collect_modules(root, module_names=("ov7251",))
                if os.geteuid() != 0:
                    self.assertEqual(mods["ov7251"]["parameters"]["restricted"], "<permission_denied>")
            finally:
                os.chmod(secret_param, 0o600)

    def test_share_safety_validator_rejects_forbidden_pii(self):
        self.assertTrue(pi.validate_share_safe({"dmi": {"product_serial": "ABC"}}))
        self.assertTrue(pi.validate_share_safe({"media": {"serial": "XYZ"}}))
        self.assertTrue(pi.validate_share_safe({"note": "12345678-1234-5678-1234-567812345678"}))
        self.assertTrue(pi.validate_share_safe({"path": "/home/alice/.config/libcamera"}))
        self.assertTrue(
            pi.validate_share_safe({"text": "running on myhost"}, forbidden_literals=("myhost",))
        )
        # Word-boundary matching prevents false positives on substrings like 'arch' in 'arch1'.
        self.assertEqual(
            pi.validate_share_safe({"osrelease": "7.3.5-arch1-1-surface"}, forbidden_literals=("arch",)),
            [],
        )

    def test_topology_bounds_unknown_link_type_and_cli_exit_codes(self):
        # Unknown top-nibble link type (3 << 28) is separated into unknown_links.
        topo = pi.decode_media_topology(
            _pack_media_device_info("ipu3-cio2", "Intel IPU3 CIO2"),
            1,
            _pack_entity(1, "ov8865 6-0010", pi.MEDIA_ENT_F_CAM_SENSOR),
            b"",
            b"",
            _pack_link(99, 1, 1, 3 << 28),
        )
        self.assertEqual(len(topo["unknown_links"]), 1)
        self.assertEqual(topo["unknown_links"][0]["link_type"], "0x30000000")
        self.assertEqual(topo["ancillary_links"], [])

        # Oversized object count (> MAX_TOPOLOGY_OBJECTS) fails closed before allocating.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            media0 = root / "sys/bus/media/devices/media0"
            media0.mkdir(parents=True)
            (media0 / "dev").write_text("250:0\n", encoding="utf-8")
            (root / "dev").mkdir()
            (root / "dev/media0").write_bytes(b"")

            def oversized_ioctl(_fd: int, req: int, buf: bytearray) -> int:
                if req == pi.MEDIA_IOC_DEVICE_INFO:
                    buf[:] = _pack_media_device_info("ipu3-cio2", "Intel IPU3 CIO2")
                    return 0
                if req == pi.MEDIA_IOC_G_TOPOLOGY:
                    struct.pack_into("<QIIQIIQIIQIIQ", buf, 0, 1, pi.MAX_TOPOLOGY_OBJECTS + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
                    return 0
                raise OSError(errno.ENOTTY, "unexpected")

            res = pi.collect_media_and_v4l2(root, ioctl_fn=oversized_ioctl, verify_chr=False)
            self.assertIn("exceeds safety bound", res["media_devices"][0]["error"])

            # CLI on an empty synthetic root succeeds deterministically with exit 0.
            empty_root = root / "empty"
            empty_root.mkdir()
            import contextlib
            import io as _io
            buf_out = _io.StringIO()
            with contextlib.redirect_stdout(buf_out):
                rc = pi.main(["--root", str(empty_root)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf_out.getvalue())["schema"], pi.SCHEMA_VERSION)

    def test_ipa_module_info_supports_both_v08_264b_and_v07_520b_layouts(self):
        v08_elf = _make_elf64_with_symbol("ipaModuleInfo", _pack_ipa_module_info_v08(1, 2, "ipu3"))
        v08 = pi.parse_ipa_module_info(v08_elf)
        self.assertEqual(
            v08,
            {
                "layout": "v0.8_264b",
                "module_api_version": 1,
                "pipeline_version": 2,
                "pipeline_name": None,
                "name": "ipu3",
            },
        )

        v07_elf = _make_elf64_with_symbol("ipaModuleInfo", _pack_ipa_module_info_v07(1, 1, "ipu3", "ipu3"))
        v07 = pi.parse_ipa_module_info(v07_elf)
        self.assertEqual(
            v07,
            {
                "layout": "v0.7_520b",
                "module_api_version": 1,
                "pipeline_version": 1,
                "pipeline_name": "ipu3",
                "name": "ipu3",
            },
        )

        # Truncated or intermediate sizes fail closed to None.
        self.assertIsNone(pi.parse_ipa_module_info(_make_elf64_with_symbol("ipaModuleInfo", b"\x00" * 263)))
        self.assertIsNone(pi.parse_ipa_module_info(_make_elf64_with_symbol("ipaModuleInfo", b"\x00" * 400)))

    def test_common_book2_hostnames_and_usernames_do_not_self_refuse_while_real_leaks_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root)
            fake_open, fake_ioctl, _, _ = self._make_fake_media_harness(root)

            # Common Book 2 hostnames/usernames ("surface", "book2", "linux") must not trip
            # static schema/osrelease/module/multiarch fields.
            report = pi.collect_inventory(
                root=root,
                env={"HOME": "/home/book2", "USER": "book2"},
                open_fn=fake_open,
                ioctl_fn=fake_ioctl,
                verify_chr=False,
                forbidden_literals=("surface", "book2", "linux", "/home/book2"),
            )
            self.assertEqual(report["schema"], "book2-passive-inventory-v1")
            self.assertEqual(report["kernel"]["osrelease"], "7.3.5-arch1-1-surface")

            # Real leaks of those same literals into kernel.version, dmi.fields, libcamera env,
            # or a global $HOME path leak anywhere (even inside modules) MUST still be rejected.
            self.assertTrue(
                pi.validate_share_safe(
                    {"kernel": {"version": "#1 SMP built on surface"}},
                    forbidden_literals=("surface",),
                )
            )
            self.assertTrue(
                pi.validate_share_safe(
                    {"libcamera": {"env_overrides": {"LIBCAMERA_LOG_FILE": "/tmp/book2.log"}}},
                    forbidden_literals=("book2",),
                )
            )
            self.assertTrue(
                pi.validate_share_safe(
                    {"modules": {"ov7251": {"parameters": {"path": "/home/book2/secret"}}}},
                    forbidden_literals=("/home/book2",),
                )
            )
            # Multiarch triplet under libcamera does not false-positive on literal "linux",
            # while an actual "linux" token outside the triplet still fails.
            self.assertEqual(
                pi.validate_share_safe(
                    {"libcamera": {"libcamera_library": {"path": "/usr/lib/x86_64-linux-gnu/libcamera.so.0.8"}}},
                    forbidden_literals=("linux",),
                ),
                [],
            )
            self.assertTrue(
                pi.validate_share_safe(
                    {"libcamera": {"env_overrides": {"LIBCAMERA_LOG_FILE": "/var/tmp/linux/out.log"}}},
                    forbidden_literals=("linux",),
                )
            )

    def test_synthetic_root_hermeticity_non_elf_sidecar_skip_and_unreadable_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "synth-root"
            outside = base / "host-outside"
            root.mkdir()
            self._build_synthetic_book2_root(root)

            # Create real files OUTSIDE synthetic root pointed to by XDG/HOME/LIBCAMERA_IPA_MODULE_PATH.
            (outside / "xdg/libcamera").mkdir(parents=True)
            (outside / "xdg/libcamera/configuration.yaml").write_text(
                "version: 1\nconfiguration:\n  ipa:\n    force_isolation: true\n",
                encoding="utf-8",
            )
            (outside / "ext-ipa").mkdir(parents=True)
            (outside / "ext-ipa/ipa_ipu3.so").write_bytes(b"\x7fELF" + b"\x00" * 64)

            # Place a non-ELF sidecar sorting alphabetically BEFORE libcamera.so.0.8.0.
            (root / "usr/lib/libcamera.so.0.0.ldscript").write_text("GROUP ( libcamera.so.0.8.0 )\n", encoding="utf-8")

            lc = pi.collect_libcamera_posture(
                root,
                env={
                    "XDG_CONFIG_HOME": str(outside / "xdg"),
                    "HOME": str(outside),
                    "LIBCAMERA_IPA_MODULE_PATH": str(outside / "ext-ipa"),
                },
            )
            # Outside host config and IPA were never read; non-ELF sidecar was skipped cleanly.
            self.assertIsNone(lc["active_configuration"])
            self.assertFalse(lc["force_isolation"])
            self.assertTrue(lc["libcamera_library"]["path"].endswith("libcamera.so.0.8.0"))
            self.assertEqual(lc["predicted_ipa_mode"], "threaded")

            # Unreadable 0000 sysfs subdirectories do not crash non-root runs.
            locked_param_dir = root / "sys/module/ov7251/parameters"
            locked_acpi_dir = root / "sys/bus/acpi/devices"
            os.chmod(locked_param_dir, 0o000)
            os.chmod(locked_acpi_dir, 0o000)
            try:
                mods = pi.collect_modules(root, module_names=("ov7251",))
                acpi = pi.collect_acpi_i2c_power(root)
                if os.geteuid() != 0:
                    self.assertEqual(mods["ov7251"].get("parameters_error"), "permission_denied")
                    self.assertEqual(acpi["acpi_devices"], {})
            finally:
                os.chmod(locked_param_dir, 0o700)
                os.chmod(locked_acpi_dir, 0o700)

    def test_synthetic_root_blocks_escaping_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "synth-root"
            outside = base / "outside-secret.txt"
            outside.write_text("HOST-SECRET-OUTSIDE-ROOT\n", encoding="utf-8")
            outside_dir = base / "outside-dir"
            outside_dir.mkdir()
            (outside_dir / "secret.yaml").write_text("secret: true\n", encoding="utf-8")
            root.mkdir()
            (root / "proc/sys/kernel").mkdir(parents=True)
            (root / "sys/class/dmi/id").mkdir(parents=True)
            (root / "etc/libcamera").mkdir(parents=True)
            (root / "opt/real").mkdir(parents=True)
            (root / "opt/real/allowed.txt").write_text("IN-ROOT-OK\n", encoding="utf-8")

            # Absolute escaping symlinks.
            os.symlink(outside, root / "proc/version")
            os.symlink(outside, root / "sys/class/dmi/id/product_name")
            os.symlink(outside, root / "etc/libcamera/configuration.yaml")
            # Relative escaping symlink and intermediate directory escape.
            os.symlink("../../outside-secret.txt", root / "proc/rel_escape")
            os.symlink("../../outside-dir", root / "etc/evil_dir")
            # Symlink loop inside root.
            os.symlink("loop_b", root / "opt/loop_a")
            os.symlink("loop_a", root / "opt/loop_b")
            # Valid relative symlink staying inside synthetic root.
            os.symlink("../../opt/real/allowed.txt", root / "etc/libcamera/in_root_link.txt")

            kernel = pi.collect_kernel_posture(root)
            dmi = pi.collect_dmi(root)
            lc = pi.collect_libcamera_posture(root, env={})
            self.assertIsNone(kernel["version"])
            self.assertEqual(kernel["errors"]["version"], "permission_denied")
            self.assertNotIn("product_name", dmi["fields"])
            self.assertEqual(dmi["errors"]["product_name"], "permission_denied")
            self.assertEqual(lc["active_configuration"]["error"], "permission_denied")
            for escaped in (
                root / "proc/version",
                root / "proc/rel_escape",
                root / "etc/evil_dir/secret.yaml",
                root / "opt/loop_a",
                outside,
            ):
                with self.assertRaises(PermissionError, msg=f"expected refusal for {escaped}"):
                    pi._open_readonly(escaped, root=root)

            # Intra-root relative symlink resolves safely through dir_fd + O_NOFOLLOW walk.
            txt, err = pi._read_text_optional(root / "etc/libcamera/in_root_link.txt", 256, root=root)
            self.assertEqual(err, None)
            self.assertEqual(txt, "IN-ROOT-OK")

            # _open_root_fd walks every component from / with O_NOFOLLOW and refuses any symlink component.
            sym_root = base / "symlink-root"
            os.symlink(root, sym_root)
            with self.assertRaises(PermissionError):
                pi._open_root_fd(Path(os.path.realpath(base)) / "symlink-root")
            with self.assertRaises(PermissionError):
                pi._open_root_fd(Path(os.path.realpath(base)) / "symlink-root/etc")
            rfd = pi._open_root_fd(Path(os.path.realpath(root)))
            os.close(rfd)

    def test_rsa_verifier_requires_exact_2048_bit_modulus(self):
        # 1024-bit RSA key must be refused by parse_rsa_spki_der, verify_rsa_sha256_pkcs1v15,
        # and extract_libcamera_pubkey (.dynsym).
        p1024 = (3 << 510) + 111
        q1024 = (3 << 510) + 123
        n1024 = p1024 * q1024
        self.assertEqual(n1024.bit_length(), 1024)
        der1024 = _make_rsa2048_spki_der(n=n1024, e=65537)
        with self.assertRaises(ValueError):
            pi.parse_rsa_spki_der(der1024)
        self.assertFalse(pi.verify_rsa_sha256_pkcs1v15(der1024, b"payload", b"\x00" * 128))
        elf1024 = _make_elf64_with_symbol(pi.LIBCAMERA_PUBKEY_SYMBOL, der1024)
        pk, src = pi.extract_libcamera_pubkey(elf1024)
        self.assertIsNone(pk)
        self.assertEqual(src, "absent")

    def test_preopen_char_devnode_check_refuses_before_opening(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_node = root / "dev/media0"
            fake_node.parent.mkdir(parents=True)
            fake_node.write_bytes(b"regular-file-not-chr")
            opened: list[Path] = []

            def spy_open(p: Path) -> int:
                opened.append(p)
                return pi._open_readonly(p)

            with self.assertRaises(ValueError):
                pi._read_media_device_topology(fake_node, expected_devt=(250, 0), open_fn=spy_open, verify_chr=True, root=root)
            with self.assertRaises(ValueError):
                pi._query_video_caps(fake_node, expected_devt=(81, 0), open_fn=spy_open, verify_chr=True, root=root)
            with self.assertRaises(ValueError):
                pi._query_sensor_controls(fake_node, expected_devt=(81, 5), open_fn=spy_open, verify_chr=True, root=root)
            self.assertEqual(opened, [], "pre-open os.stat must reject non-chr node before open_fn runs")

    def test_yaml_version_scope_module_paths_precedence_and_oversized_sign(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root)
            cfg = root / "etc/libcamera/configuration.yaml"
            cfg.parent.mkdir(parents=True)

            # 1) version: 1.0 (float, not exact integer 1) must be ignored by libcamera v0.8.0.
            cfg.write_text("version: 1.0\nconfiguration:\n  ipa:\n    force_isolation: true\n", encoding="utf-8")
            lc_v10 = pi.collect_libcamera_posture(root, env={})
            self.assertFalse(lc_v10["active_configuration"]["version_valid"])
            self.assertFalse(lc_v10["force_isolation"])
            self.assertEqual(lc_v10["predicted_ipa_mode"], "threaded")

            # 2) force_isolation: true outside configuration.ipa must be ignored.
            cfg.write_text(
                "version: 1\nother:\n  ipa:\n    force_isolation: true\nconfiguration:\n  other:\n    force_isolation: true\n",
                encoding="utf-8",
            )
            lc_scope = pi.collect_libcamera_posture(root, env={})
            self.assertTrue(lc_scope["active_configuration"]["version_valid"])
            self.assertFalse(lc_scope["force_isolation"])
            self.assertEqual(lc_scope["predicted_ipa_mode"], "threaded")

            # 3) configuration.ipa.module_paths takes precedence over default IPA_MODULE_DIR:
            # an unsigned ipa_ipu3.so in the configured path forces isolated mode even when
            # /usr/lib/libcamera/ipa/ipa_ipu3.so is properly signed.
            custom_ipa_dir = root / "opt/custom-ipa"
            custom_ipa_dir.mkdir(parents=True)
            unsigned_ipa = _make_elf64_with_symbol("ipaModuleInfo", _pack_ipa_module_info_v08(1, 1, "ipu3"))
            (custom_ipa_dir / "ipa_ipu3.so").write_bytes(unsigned_ipa)
            cfg.write_text(
                "version: 1\nconfiguration:\n  ipa:\n    module_paths:\n      - /opt/custom-ipa\n",
                encoding="utf-8",
            )
            lc_modpath = pi.collect_libcamera_posture(root, env={})
            self.assertTrue(lc_modpath["ipa_ipu3"]["path"].endswith("/opt/custom-ipa/ipa_ipu3.so"))
            self.assertFalse(lc_modpath["ipa_ipu3"]["sign_present"])
            self.assertEqual(lc_modpath["predicted_ipa_mode"], "isolated")

            # Non-empty LIBCAMERA_IPA_MODULE_PATH overrides YAML module_paths.
            lc_env_override = pi.collect_libcamera_posture(
                root, env={"LIBCAMERA_IPA_MODULE_PATH": "/usr/lib/libcamera/ipa"}
            )
            self.assertTrue(lc_env_override["ipa_ipu3"]["signature_valid"])
            self.assertEqual(lc_env_override["predicted_ipa_mode"], "threaded")

            # 4) Ambiguous/unparseable configuration.ipa.module_paths fails closed to indeterminate.
            cfg.write_text(
                "version: 1\nconfiguration:\n  ipa:\n    module_paths: &anchor_paths\n      - *alias\n",
                encoding="utf-8",
            )
            lc_ambig = pi.collect_libcamera_posture(root, env={})
            self.assertTrue(lc_ambig["active_configuration"]["module_paths_ambiguous"])
            self.assertEqual(lc_ambig["predicted_ipa_mode"], "indeterminate_configured_module_paths")

            # 5) Oversized (>4096 B) .sign sidecar sets sign_err="exceeds_read_limit" without crashing.
            cfg.unlink()
            (root / "usr/lib/libcamera/ipa/ipa_ipu3.so.sign").write_bytes(b"\x00" * 5000)
            lc_bigsig = pi.collect_libcamera_posture(root, env={})
            self.assertFalse(lc_bigsig["ipa_ipu3"]["sign_present"])
            self.assertEqual(lc_bigsig["ipa_ipu3"]["sign_error"], "exceeds_read_limit")
            self.assertEqual(lc_bigsig["predicted_ipa_mode"], "isolated")

    def test_narrowed_share_safety_catches_param_error_osrelease_and_dynamic_key_leaks(self):
        # Narrowed exemptions: modules.*.parameters.* and error fields MUST NOT be exempt.
        self.assertTrue(
            pi.validate_share_safe(
                {"modules": {"ov7251": {"parameters": {"debug": "myhost"}}}},
                forbidden_literals=("myhost",),
            )
        )
        self.assertTrue(
            pi.validate_share_safe(
                {"media_v4l2": {"media_devices": [{"error": "failed on myhost"}]}},
                forbidden_literals=("myhost",),
            )
        )
        # Custom hostname inside kernel.osrelease MUST be rejected, while known upstream token
        # ("surface") in 7.3.5-arch1-1-surface passes for host "surface".
        self.assertTrue(
            pi.validate_share_safe(
                {"kernel": {"osrelease": "7.3.5-myhost-custom"}},
                forbidden_literals=("myhost",),
            )
        )
        self.assertEqual(
            pi.validate_share_safe(
                {"kernel": {"osrelease": "7.3.5-arch1-1-surface"}},
                forbidden_literals=("surface",),
            ),
            [],
        )
        # Dynamic dictionary keys leaking hostname, UUID, or /home path MUST be rejected
        # without echoing the offending key text in diagnostics.
        secret_key = "param_secretbox_1"
        key_findings = pi.validate_share_safe(
            {"modules": {"ov7251": {"parameters": {secret_key: "0"}}}},
            forbidden_literals=("secretbox",),
        )
        self.assertTrue(key_findings)
        for msg in key_findings:
            self.assertNotIn(secret_key, msg)
            self.assertNotIn("secretbox", msg)

        uuid_key = "12345678-1234-5678-1234-567812345678"
        uuid_findings = pi.validate_share_safe(
            {"acpi_i2c_power": {"i2c_devices": {uuid_key: {"name": "ov7251"}}}}
        )
        self.assertTrue(uuid_findings)
        for msg in uuid_findings:
            self.assertNotIn(uuid_key, msg)

    def test_yaml_force_isolation_strict_libcamera_bool_semantics(self):
        # libcamera v0.8.0 ValueNode::Accessor<bool>::get() accepts ONLY exact
        # case-sensitive "true" / "false"; yes/on/1/True return std::nullopt -> threaded.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root)
            cfg = root / "etc/libcamera/configuration.yaml"
            cfg.parent.mkdir(parents=True)

            for non_true in ("yes", "on", "1", "True", "TRUE", "false", "no", "0"):
                cfg.write_text(
                    f"version: 1\nconfiguration:\n  ipa:\n    force_isolation: {non_true}\n",
                    encoding="utf-8",
                )
                lc = pi.collect_libcamera_posture(root, env={})
                self.assertFalse(lc["force_isolation"], f"expected False for {non_true!r}")
                self.assertEqual(lc["predicted_ipa_mode"], "threaded", f"expected threaded for {non_true!r}")

            for exact_true in ("true", '"true"', "'true'"):
                cfg.write_text(
                    f"version: 1\nconfiguration:\n  ipa:\n    force_isolation: {exact_true}\n",
                    encoding="utf-8",
                )
                lc = pi.collect_libcamera_posture(root, env={})
                self.assertTrue(lc["force_isolation"], f"expected True for {exact_true!r}")
                self.assertEqual(lc["predicted_ipa_mode"], "isolated", f"expected isolated for {exact_true!r}")

    def test_all_non_dynamic_report_keys_are_in_static_schema_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root)
            fake_open, fake_ioctl, _, _ = self._make_fake_media_harness(root)

            # Force a module attribute read error when non-root to exercise *_error keys.
            srcver = root / "sys/module/ov7251/srcversion"
            os.chmod(srcver, 0o000)
            try:
                report = pi.collect_inventory(
                    root=root,
                    env={"HOME": "/home/alice", "USER": "alice"},
                    open_fn=fake_open,
                    ioctl_fn=fake_ioctl,
                    verify_chr=False,
                    # Literals overlapping topology/module static key names must not trigger
                    # dynamic-key misclassification when those keys are in STATIC_SCHEMA_KEYS.
                    forbidden_literals=("ancillary", "primary", "interface", "source", "sink", "flags", "srcversion"),
                )
            finally:
                os.chmod(srcver, 0o600)

            missing_static_keys: list[tuple[tuple[str, ...], str]] = []

            def _audit(node: object, schema_path: tuple[str, ...]) -> None:
                if isinstance(node, dict):
                    is_dynamic = schema_path in pi.DYNAMIC_KEY_CONTAINER_PATHS
                    for key, value in node.items():
                        key_str = str(key)
                        if not is_dynamic and key_str not in pi.STATIC_SCHEMA_KEYS:
                            missing_static_keys.append((schema_path, key_str))
                        child_seg = "*" if is_dynamic else key_str
                        _audit(value, schema_path + (child_seg,))
                elif isinstance(node, list):
                    for item in node:
                        _audit(item, schema_path + ("*",))

            _audit(report, ())
            self.assertEqual(missing_static_keys, [])
            self.assertIn(
                ("media_v4l2", "media_devices", "*", "topology", "interface_links", "*", "entity_name"),
                pi.EXACT_NON_PII_LEAF_PATHS,
            )
            # Every emitted module attr error key is also registered in STATIC_SCHEMA_KEYS.
            for attr in ("srcversion", "taint", "version", "initstate", "refcnt", "coresize"):
                self.assertIn(f"{attr}_error", pi.STATIC_SCHEMA_KEYS)

    def test_proxy_paths_and_config_paths_env_and_yaml_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root)
            cfg = root / "etc/libcamera/configuration.yaml"
            cfg.parent.mkdir(parents=True)

            # Create YAML-configured and env-configured proxy + IPA config files inside root.
            nonexec_proxy_dir = root / "opt/nonexec-proxy"
            nonexec_proxy_dir.mkdir(parents=True)
            nonexec_proxy = nonexec_proxy_dir / "ipu3_ipa_proxy"
            nonexec_proxy.write_bytes(b"\x7fELF-nonexec-proxy")
            os.chmod(nonexec_proxy, 0o644)

            yaml_proxy_dir = root / "opt/yaml-proxy"
            yaml_proxy_dir.mkdir(parents=True)
            yaml_proxy_bytes = b"\x7fELF-yaml-proxy"
            yaml_proxy = yaml_proxy_dir / "ipu3_ipa_proxy"
            yaml_proxy.write_bytes(yaml_proxy_bytes)
            os.chmod(yaml_proxy, 0o755)

            env_proxy_dir = root / "opt/env-proxy"
            env_proxy_dir.mkdir(parents=True)
            env_proxy_bytes = b"\x7fELF-env-proxy"
            env_proxy = env_proxy_dir / "ipu3_ipa_proxy"
            env_proxy.write_bytes(env_proxy_bytes)
            os.chmod(env_proxy, 0o755)

            # Config paths search `<dir>/ipu3/` only (parent-level files must be ignored).
            yaml_cfg_dir = root / "opt/yaml-ipa-cfg"
            (yaml_cfg_dir / "ipu3").mkdir(parents=True)
            (yaml_cfg_dir / "parent_ignored.yaml").write_text("ignored: true\n", encoding="utf-8")
            yaml_tuning = b"version: 1\ntuning: yaml\n"
            (yaml_cfg_dir / "ipu3/ov5693.yaml").write_bytes(yaml_tuning)

            env_cfg_dir = root / "opt/env-ipa-cfg"
            (env_cfg_dir / "ipu3").mkdir(parents=True)
            (env_cfg_dir / "parent_ignored.yaml").write_text("ignored: true\n", encoding="utf-8")
            env_tuning = b"version: 1\ntuning: env\n"
            (env_cfg_dir / "ipu3/ov5693.yaml").write_bytes(env_tuning)

            # 1) Default system executable proxy and system IPU3 IPA config file discovered cleanly.
            lc_default = pi.collect_libcamera_posture(root, env={})
            self.assertTrue(lc_default["effective_ipu3_ipa_proxy"]["path"].endswith("/usr/lib/libcamera/ipu3_ipa_proxy"))
            self.assertEqual(len(lc_default["ipu3_ipa_config_files"]), 1)
            self.assertEqual(lc_default["ipu3_ipa_config_files"][0]["name"], "uncalibrated.yaml")

            # 2) YAML configuration.ipa.{proxy_paths, config_paths} take precedence over defaults;
            # non-executable proxy in higher-precedence dir is listed in ipu3_ipa_proxy_paths
            # but skipped when selecting effective_ipu3_ipa_proxy.
            cfg.write_text(
                "version: 1\nconfiguration:\n  ipa:\n"
                "    proxy_paths:\n      - /opt/nonexec-proxy\n      - /opt/yaml-proxy\n"
                "    config_paths:\n      - /opt/yaml-ipa-cfg\n",
                encoding="utf-8",
            )
            lc_yaml = pi.collect_libcamera_posture(root, env={})
            self.assertEqual(lc_yaml["active_configuration"]["proxy_paths"], ["/opt/nonexec-proxy", "/opt/yaml-proxy"])
            self.assertEqual(lc_yaml["active_configuration"]["config_paths"], ["/opt/yaml-ipa-cfg"])
            self.assertTrue(lc_yaml["effective_ipu3_ipa_proxy"]["path"].endswith("/opt/yaml-proxy/ipu3_ipa_proxy"))
            self.assertEqual(
                lc_yaml["effective_ipu3_ipa_proxy"]["sha256"],
                hashlib.sha256(yaml_proxy_bytes).hexdigest(),
            )
            self.assertEqual(len(lc_yaml["ipu3_ipa_proxy_paths"]), 3)
            self.assertTrue(lc_yaml["ipu3_ipa_proxy_paths"][0].endswith("/opt/nonexec-proxy/ipu3_ipa_proxy"))
            self.assertTrue(lc_yaml["ipu3_ipa_config_files"][0]["path"].endswith("/opt/yaml-ipa-cfg/ipu3/ov5693.yaml"))
            self.assertEqual(
                lc_yaml["ipu3_ipa_config_files"][0]["sha256"],
                hashlib.sha256(yaml_tuning).hexdigest(),
            )
            self.assertFalse(
                any(item["name"] == "parent_ignored.yaml" for item in lc_yaml["ipu3_ipa_config_files"])
            )

            # 3) Non-empty LIBCAMERA_IPA_PROXY_PATH and LIBCAMERA_IPA_CONFIG_PATH override YAML lists.
            lc_env = pi.collect_libcamera_posture(
                root,
                env={
                    "LIBCAMERA_IPA_PROXY_PATH": "/opt/env-proxy",
                    "LIBCAMERA_IPA_CONFIG_PATH": "/opt/env-ipa-cfg",
                },
            )
            self.assertTrue(lc_env["effective_ipu3_ipa_proxy"]["path"].endswith("/opt/env-proxy/ipu3_ipa_proxy"))
            self.assertEqual(
                lc_env["effective_ipu3_ipa_proxy"]["sha256"],
                hashlib.sha256(env_proxy_bytes).hexdigest(),
            )
            self.assertTrue(lc_env["ipu3_ipa_config_files"][0]["path"].endswith("/opt/env-ipa-cfg/ipu3/ov5693.yaml"))
            self.assertEqual(
                lc_env["ipu3_ipa_config_files"][0]["sha256"],
                hashlib.sha256(env_tuning).hexdigest(),
            )
            self.assertFalse(
                any(item["name"] == "parent_ignored.yaml" for item in lc_env["ipu3_ipa_config_files"])
            )
            # YAML-only paths were overridden by env, so only env + system default appear.
            self.assertFalse(any("/opt/yaml-proxy/" in p for p in lc_env["ipu3_ipa_proxy_paths"]))
            self.assertFalse(any("/opt/yaml-ipa-cfg/" in item["path"] for item in lc_env["ipu3_ipa_config_files"]))

            # 4) LIBCAMERA_IPU3_TUNING_FILE overrides config search directly without substituting
            # fallback tuning files (both when present and when missing).
            custom_tuning_file = root / "opt/custom-tuning.yaml"
            custom_tuning_bytes = b"version: 1\ntuning: direct-override\n"
            custom_tuning_file.write_bytes(custom_tuning_bytes)
            lc_tune_ok = pi.collect_libcamera_posture(
                root,
                env={
                    "LIBCAMERA_IPU3_TUNING_FILE": "/opt/custom-tuning.yaml",
                    "LIBCAMERA_IPA_CONFIG_PATH": "/opt/env-ipa-cfg",
                },
            )
            self.assertIsNotNone(lc_tune_ok["ipu3_tuning_file_override"])
            self.assertEqual(
                lc_tune_ok["ipu3_tuning_file_override"]["sha256"],
                hashlib.sha256(custom_tuning_bytes).hexdigest(),
            )
            self.assertEqual(lc_tune_ok["ipu3_ipa_config_files"], [lc_tune_ok["ipu3_tuning_file_override"]])

            lc_tune_missing = pi.collect_libcamera_posture(
                root,
                env={
                    "LIBCAMERA_IPU3_TUNING_FILE": "/opt/does-not-exist.yaml",
                    "LIBCAMERA_IPA_CONFIG_PATH": "/opt/env-ipa-cfg",
                },
            )
            self.assertEqual(lc_tune_missing["ipu3_tuning_file_override"]["error"], "missing")
            self.assertEqual(lc_tune_missing["ipu3_ipa_config_files"], [lc_tune_missing["ipu3_tuning_file_override"]])

            # 5) Ambiguous YAML proxy_paths / config_paths set ambiguity flags cleanly.
            cfg.write_text(
                "version: 1\nconfiguration:\n  ipa:\n"
                "    proxy_paths: &p_anchor\n      - *p_alias\n"
                "    config_paths: &c_anchor\n      - *c_alias\n",
                encoding="utf-8",
            )
            lc_ambig = pi.collect_libcamera_posture(root, env={})
            self.assertTrue(lc_ambig["proxy_paths_ambiguous"])
            self.assertTrue(lc_ambig["config_paths_ambiguous"])

    def test_review_hardening_devt_readlink_yaml_and_share_safety_edge_cases(self):
        # 1) Missing or invalid sysfs dev attribute refuses media open (0 opens) and
        #    devnode verifiers require expected_devt != None when verify_chr=True.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sys/bus/media/devices/media0").mkdir(parents=True)
            (root / "sys/bus/media/devices/media1").mkdir(parents=True)
            (root / "sys/bus/media/devices/media1/dev").write_text("bad:devt\n", encoding="utf-8")
            (root / "dev").mkdir()
            (root / "dev/media0").write_bytes(b"")
            (root / "dev/media1").write_bytes(b"")
            opened: list[Path] = []

            def spy_open(p: Path) -> int:
                opened.append(p)
                return pi._open_readonly(p)

            res = pi.collect_media_and_v4l2(root, open_fn=spy_open, verify_chr=True)
            self.assertEqual(opened, [])
            errs = {d["sysfs_name"]: d.get("error") for d in res["media_devices"]}
            self.assertEqual(errs["media0"], "missing_or_invalid_devt")
            self.assertEqual(errs["media1"], "missing_or_invalid_devt")
            with self.assertRaises(ValueError):
                pi._verify_char_devnode_path(root / "dev/media0", None)
            fd = pi._open_readonly(root / "dev/media0", root=root)
            try:
                with self.assertRaises(ValueError):
                    pi._verify_char_devnode_fd(fd, root / "dev/media0", None)
            finally:
                os.close(fd)

        # 2) _ensure_within_root on symlink loop never raises uncaught RuntimeError, and
        #    _readlink_name confines ACPI/I2C reads under synthetic --root.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "synth-root"
            outside_dev = base / "outside-acpi"
            outside_dev.mkdir()
            os.symlink("/outside/target/secret_phys", outside_dev / "physical_node")
            os.symlink("/outside/target/secret_drv", outside_dev / "driver")
            (root / "sys/bus/acpi/devices").mkdir(parents=True)
            (root / "sys/bus/i2c/devices").mkdir(parents=True)
            os.symlink(outside_dev, root / "sys/bus/acpi/devices/INT347E:00")
            os.symlink(outside_dev, root / "sys/bus/i2c/devices/i2c-INT347E:00")
            os.symlink("loop_b", root / "loop_a")
            os.symlink("loop_a", root / "loop_b")

            # Must not raise RuntimeError on symlink loop.
            resolved_loop = pi._ensure_within_root(root / "loop_a", root)
            self.assertTrue(resolved_loop.is_relative_to(Path(os.path.realpath(root))))
            self.assertIsNone(pi._readlink_name(root / "sys/bus/acpi/devices/INT347E:00/physical_node", root=root))
            self.assertIsNone(pi._readlink_name(root / "sys/bus/i2c/devices/i2c-INT347E:00/driver", root=root))
            acpi = pi.collect_acpi_i2c_power(root)
            self.assertNotIn("physical_node", acpi["acpi_devices"].get("INT347E:00", {}))

        # 3) Quoted YAML version ("1"/'1' accepted, "1.0" rejected), inline flow
        #    configuration.ipa fails closed on force_isolation_ambiguous, and oversized
        #    configuration.yaml stops fallback and fails closed to indeterminate.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_synthetic_book2_root(root)
            etc_cfg = root / "etc/libcamera/configuration.yaml"
            share_cfg = root / "usr/share/libcamera/configuration.yaml"
            etc_cfg.parent.mkdir(parents=True)
            share_cfg.parent.mkdir(parents=True, exist_ok=True)
            share_cfg.write_text("version: 1\nconfiguration:\n  ipa:\n    force_isolation: true\n", encoding="utf-8")

            for quoted_one in ('"1"', "'1'"):
                etc_cfg.write_text(
                    f"version: {quoted_one}\nconfiguration:\n  ipa:\n    force_isolation: true\n",
                    encoding="utf-8",
                )
                lc_q = pi.collect_libcamera_posture(root, env={})
                self.assertTrue(lc_q["active_configuration"]["version_valid"], quoted_one)
                self.assertTrue(lc_q["force_isolation"], quoted_one)
                self.assertEqual(lc_q["predicted_ipa_mode"], "isolated")

            etc_cfg.write_text('version: "1.0"\nconfiguration:\n  ipa:\n    force_isolation: true\n', encoding="utf-8")
            lc_q10 = pi.collect_libcamera_posture(root, env={})
            self.assertFalse(lc_q10["active_configuration"]["version_valid"])
            self.assertFalse(lc_q10["force_isolation"])

            etc_cfg.write_text("version: 1\nconfiguration:\n  ipa: { force_isolation: true }\n", encoding="utf-8")
            lc_flow = pi.collect_libcamera_posture(root, env={})
            self.assertTrue(lc_flow["force_isolation_ambiguous"])
            self.assertEqual(lc_flow["predicted_ipa_mode"], "indeterminate_ambiguous_force_isolation")
            # Env override still takes precedence over ambiguous config.
            lc_flow_env = pi.collect_libcamera_posture(root, env={"LIBCAMERA_IPA_FORCE_ISOLATION": "1"})
            self.assertEqual(lc_flow_env["predicted_ipa_mode"], "isolated")

            # Oversized etc/configuration.yaml must stop search (not fall through to share_cfg)
            # and fail closed to indeterminate_unreadable_configuration.
            etc_cfg.write_text("x" * 300000, encoding="utf-8")
            lc_big = pi.collect_libcamera_posture(root, env={})
            self.assertEqual(lc_big["active_configuration"]["error"], "exceeds_read_limit")
            self.assertTrue(lc_big["active_configuration"]["path"].endswith("/etc/libcamera/configuration.yaml"))
            self.assertEqual(lc_big["predicted_ipa_mode"], "indeterminate_unreadable_configuration")

        # 4) Underscore-adjacent UUID, 2-char hostname/username ("pc"), and compound
        #    hostname containing an upstream release token ("my-linux-box") are all rejected.
        self.assertTrue(
            pi.validate_share_safe({"kernel": {"osrelease": "7.3.5_12345678-1234-4678-9234-567812345678"}})
        )
        self.assertTrue(
            pi.validate_share_safe(
                {"modules": {"ov7251": {"parameters": {"host": "pc"}}}},
                forbidden_literals=("pc",),
            )
        )
        self.assertTrue(
            pi.validate_share_safe(
                {"modules": {"ov7251": {"parameters": {"pc_debug": "1"}}}},
                forbidden_literals=("pc",),
            )
        )
        self.assertTrue(
            pi.validate_share_safe(
                {"kernel": {"osrelease": "7.3.5-my-linux-box"}},
                forbidden_literals=("my-linux-box",),
            )
        )
        self.assertTrue(
            pi.validate_share_safe(
                {"kernel": {"version": "Linux version 7.3.5-my-linux-box (<builder-redacted>) #1 SMP"}},
                forbidden_literals=("my-linux-box",),
            )
        )
        self.assertEqual(
            pi.validate_share_safe(
                {"kernel": {"osrelease": "7.3.5-arch1-1-surface"}},
                forbidden_literals=("surface",),
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()

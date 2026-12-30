#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Finalize one private, unsigned nFPM 2.47.0 Debian build before publication."""

import gzip
import io
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import zlib


def require(condition, message):
    if not condition:
        raise ValueError(message)


def header(source, name, limit):
    raw = source.read(60)
    size = raw[48:58].rstrip(b" ")
    require(raw[:16] == name.ljust(16) and raw[16:28].rstrip(b" ").isdigit()
            and raw[28:48] == b"0     0     100644  " and raw[58:] == b"`\n" and size.isdigit()
            and 0 < int(size) <= limit, f"expected bounded {name!r} ar member")
    return raw, int(size)


class Member:
    """Keep gzip reads within one ar member, excluding the alignment byte."""

    def __init__(self, source, size):
        self.source = source
        self.remaining = size

    def read(self, size):
        data = self.source.read(min(size, self.remaining))
        self.remaining -= len(data)
        return data


def members(stream, limit):
    # nFPM uses GNU tar. Read headers explicitly so a bad header after a valid
    # member cannot be mistaken for end-of-archive.
    names = set()
    link = None
    while True:
        block = stream.read(512)
        if block == bytes(512):
            tail = stream.read(10241)
            require(names and link is None and 512 <= len(tail) <= 10240
                    and len(tail) % 512 == 0 and not any(tail), "invalid tar ending")
            return
        item = tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
        require(0 <= item.size <= limit - stream.tell() and len(names) < 10000,
                "tar exceeds staging limits")
        end = stream.tell() + (item.size + 511) // 512 * 512
        if item.type == tarfile.GNUTYPE_LONGLINK:
            require(link is None and 1 < item.size <= 4096, "invalid GNU link")
            target = stream.read(item.size)
            require(target.endswith(b"\0") and b"\0" not in target[:-1], "invalid GNU link target")
            link = target[:-1].decode()
        else:
            if link is not None:
                require(item.issym(), "unexpected GNU link target")
                item.linkname, link = link, None
            name = item.name.removeprefix("./")
            require(name not in names and not {"", ".", ".."}.intersection(name.split("/")),
                    "invalid or duplicate tar path")
            names.add(name)
            yield name, item
        require(stream.seek(end) == end, "truncated tar")


def installed_size(stream):
    total = 0
    for _, item in members(stream, 1 << 30):
        if item.type == tarfile.REGTYPE:
            size = item.size
        elif item.issym() and item.linkname and not item.size:
            size = len(item.linkname.encode())
        elif item.isdir() and not item.size:
            size = 1024
        else:
            raise ValueError("unsupported data member")
        total += (size + 1023) // 1024
    return total


def corrected_control(compressed, total):
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as gz:
        raw = gz.read((4 << 20) + 1)
    require(len(raw) <= 4 << 20, "oversized control tar")
    stream = io.BytesIO(raw)
    result = None
    for name, item in members(stream, len(raw)):
        require(item.type == tarfile.REGTYPE and "/" not in name, "unsupported control member")
        if name != "control":
            continue
        start = stream.tell()
        body = stream.read(item.size)
        require(body.endswith(b"\n") and b"\r" not in body and b"\0" not in body,
                "invalid control text")
        lines = body[:-1].split(b"\n")
        fields = set()
        key = None
        for i, line in enumerate(lines):
            if line.startswith((b" ", b"\t")):
                require(key and key != b"installed-size", "unexpected continuation")
                continue
            key, sep, _ = line.partition(b":")
            key = key.lower()
            require(sep and re.fullmatch(rb"[a-z0-9-]+", key) and key not in fields,
                    "invalid or duplicate control field")
            fields.add(key)
            if key == b"installed-size":
                require(re.fullmatch(rb"Installed-Size: [0-9]+", line), "invalid Installed-Size")
                lines[i] = f"Installed-Size: {total}".encode()
        require(b"installed-size" in fields, "missing Installed-Size")
        updated = b"\n".join(lines) + b"\n"
        end = start + (item.size + 511) // 512 * 512
        item.size = len(updated)
        result = (raw[:start - 512] + item.tobuf(tarfile.GNU_FORMAT) + updated
                  + bytes(-len(updated) % 512) + raw[end:])
    require(result is not None, "missing control")
    return gzip.compress(result, compresslevel=9, mtime=0)


def finalize(path):
    parent, info = path.parent.lstat(), path.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_mode & 0o777 == 0o700
            and parent.st_uid == info.st_uid == os.geteuid() and path.suffix == ".deb"
            and stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o7000,
            "expected private staging directory and unpublished regular .deb")
    with path.open("rb") as source:
        require(source.read(8) == b"!<arch>\n", "invalid ar magic")
        binary, size = header(source, b"debian-binary", 4)
        require(size == 4 and source.read(4) == b"2.0\n", "invalid Debian version")
        control, size = header(source, b"control.tar.gz", 4 << 20)
        compressed = source.read(size)
        require(size % 2 == 0 or source.read(1) == b"\n", "invalid control padding")
        offset = source.tell()
        _, size = header(source, b"data.tar.gz", 1 << 30)
        require(source.tell() + size + size % 2 == info.st_size, "extra or truncated ar member")
        with gzip.GzipFile(fileobj=Member(source, size)) as gz:
            total = installed_size(gz)
        require(size % 2 == 0 or source.read(1) == b"\n", "invalid data padding")
        corrected = corrected_control(compressed, total)
        source.seek(offset)
        with tempfile.TemporaryDirectory(dir=path.parent) as temp:
            new = Path(temp) / path.name
            with new.open("wb") as output:
                output.write(b"!<arch>\n" + binary + b"2.0\n")
                output.write(control[:48] + f"{len(corrected):<10}`\n".encode())
                output.write(corrected + b"\n" * (len(corrected) % 2))
                shutil.copyfileobj(source, output)
            require(new.stat().st_gid == info.st_gid, "staging group changed")
            new.chmod(stat.S_IMODE(info.st_mode))
            new.replace(path)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: fix-installed-size.py STAGED.deb")
    try:
        finalize(Path(sys.argv[1]))
    except (ValueError, OSError, EOFError, tarfile.TarError, zlib.error) as error:
        sys.exit(f"refusing to finalize Debian package: {error}")

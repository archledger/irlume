#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Verify a complete downloaded release; optionally emit SLSA subjects.

Requires GnuPG, dpkg-deb, zstd, and rpm (with rpm2cpio) if an RPM is present.
Packages are inspected, never installed or executed. Missing assets always
fail, including manual finalization. Python 3.11+; no third-party Python
dependencies.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import posixpath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

from release_sbom import HISTORICAL_PRE_PAM_VIEW_CRATES, SHIPPED_CRATES, validate_sbom

ROOT = Path(__file__).resolve().parent.parent
FINGERPRINT = "F35053398E3C80FE20891B82C10B8492BD7F30C6"
LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)")
ELF_MAGIC = b"\x7fELF"
HOME_PATH_BYTES = b"/home/"
HOME_PATH_REDACT = re.compile(r"(^|/)home/[^\s/\"':;,)}\]>]+")
SCAN_CHUNK_BYTES = 1024 * 1024
MAX_BUILDINFO_BYTES = 10 * 1024 * 1024
CPIO_NEWC_MAGICS = {b"070701", b"070702"}
CPIO_HEADER_SIZE = 110
CPIO_MAX_NAME_SIZE = 65536
TAR_BLOCK_BYTES = 512
TAR_EOF_BYTES = TAR_BLOCK_BYTES * 2


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing regular file: {path.name}")


def command(args, failure):
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    if result.returncode:
        raise ValueError(failure)
    return result.stdout


def redact_home(text):
    return HOME_PATH_REDACT.sub(r"\1home/<redacted>", text)


def format_elf_finding(member_name, count):
    clean_name = redact_home(member_name.removeprefix("./"))
    noun = "match" if count == 1 else "matches"
    return f"{clean_name} ({count} /home/ {noun})"


def read_exact(stream, size):
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError("unexpected end of stream")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def skip_exact(stream, size):
    remaining = size
    while remaining > 0:
        chunk = stream.read(min(SCAN_CHUNK_BYTES, remaining))
        if not chunk:
            raise EOFError("unexpected end of stream")
        remaining -= len(chunk)


def count_home_paths(stream, remaining=None):
    """Count non-overlapping b'/home/' occurrences in bounded memory."""
    needle = HOME_PATH_BYTES
    overlap = len(needle) - 1
    tail = b""
    count = 0
    while True:
        if remaining is not None:
            if remaining == 0:
                break
            chunk = stream.read(min(SCAN_CHUNK_BYTES, remaining))
            if not chunk:
                raise EOFError("unexpected end of archive entry")
            remaining -= len(chunk)
        else:
            chunk = stream.read(SCAN_CHUNK_BYTES)
            if not chunk:
                break
        buf = tail + chunk
        pos = 0
        while True:
            idx = buf.find(needle, pos)
            if idx < 0:
                break
            count += 1
            pos = idx + len(needle)
        tail = buf[max(pos, len(buf) - overlap):]
    return count


def inspect_buildinfo(raw, failure):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(failure + " (non-UTF-8 .BUILDINFO)") from error
    seen_builddir = False
    seen_startdir = False
    findings = []

    def record(item):
        if item not in findings:
            findings.append(item)

    for lineno, line in enumerate(text.splitlines(), 1):
        key, sep, value = line.partition("=")
        if sep:
            key = key.strip()
            value = value.strip()
            if key == "builddir" and value:
                seen_builddir = True
            elif key == "startdir" and value:
                seen_startdir = True
            if key in {"builddir", "startdir"}:
                if value == "/home" or "/home/" in value:
                    record(f".BUILDINFO {key}")
            elif "/home/" in line:
                label = redact_home(key) if key else f"line {lineno}"
                record(f".BUILDINFO {label}")
        elif "/home/" in line:
            record(f".BUILDINFO line {lineno}")
    if not seen_builddir:
        raise ValueError(failure + " (missing builddir in .BUILDINFO)")
    if not seen_startdir:
        raise ValueError(failure + " (missing startdir in .BUILDINFO)")
    return findings


def normalize_member_name(name):
    return posixpath.normpath(name)


class TarStreamTracker:
    """Track stream length and highest non-zero byte offset in O(1) memory."""

    def __init__(self, stream):
        self._stream = stream
        self.total = 0
        self.last_nonzero = 0

    def read(self, size=-1):
        data = self._stream.read(size)
        if data:
            stripped = data.rstrip(b"\x00")
            if stripped:
                self.last_nonzero = self.total + len(stripped)
            self.total += len(data)
        return data


def inspect_tar_stream(args, failure, *, require_arch_metadata=False, check_builder_paths=True):
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    tracker = TarStreamTracker(proc.stdout)
    seen_pkginfo = False
    seen_buildinfo = False
    last_member_end = 0
    findings = []
    try:
        try:
            with tarfile.open(fileobj=tracker, mode="r|") as archive:
                for member in archive:
                    padded = ((member.size + TAR_BLOCK_BYTES - 1) // TAR_BLOCK_BYTES) * TAR_BLOCK_BYTES
                    last_member_end = max(last_member_end, member.offset_data + padded)
                    if not member.isreg():
                        continue
                    stream = archive.extractfile(member)
                    if stream is None:
                        continue
                    norm_name = normalize_member_name(member.name)
                    if require_arch_metadata and norm_name == ".PKGINFO":
                        seen_pkginfo = True
                        continue
                    if require_arch_metadata and norm_name == ".BUILDINFO":
                        if member.size > MAX_BUILDINFO_BYTES:
                            raise ValueError(failure + " (.BUILDINFO too large)")
                        seen_buildinfo = True
                        buildinfo_findings = inspect_buildinfo(stream.read(), failure)
                        if check_builder_paths:
                            for item in buildinfo_findings:
                                if item not in findings:
                                    findings.append(item)
                        continue
                    if not check_builder_paths or member.size < len(ELF_MAGIC):
                        continue
                    if stream.read(len(ELF_MAGIC)) != ELF_MAGIC:
                        continue
                    matches = count_home_paths(stream)
                    if matches:
                        findings.append(format_elf_finding(norm_name, matches))
            while tracker.read(SCAN_CHUNK_BYTES):
                pass
        except (tarfile.TarError, EOFError, OSError) as error:
            raise ValueError(failure) from error
    except BaseException:
        if proc.poll() is None:
            proc.kill()
        proc.stdout.close()
        proc.wait()
        raise
    proc.stdout.close()
    if proc.wait():
        raise ValueError(failure)
    if (
        tracker.total == 0
        or tracker.total % TAR_BLOCK_BYTES != 0
        or tracker.total - last_member_end < TAR_EOF_BYTES
        or tracker.last_nonzero > last_member_end
    ):
        raise ValueError(failure + " (truncated or malformed tar end marker)")
    if require_arch_metadata:
        if not seen_pkginfo:
            raise ValueError(failure + " (missing .PKGINFO)")
        if not seen_buildinfo:
            raise ValueError(failure + " (missing .BUILDINFO)")
    return findings


def inspect_rpm_stream(path, failure, *, check_builder_paths=True):
    proc = subprocess.Popen(["rpm2cpio", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    findings = []
    saw_trailer = False
    try:
        try:
            stream = proc.stdout
            while True:
                header = read_exact(stream, CPIO_HEADER_SIZE)
                if header[:6] not in CPIO_NEWC_MAGICS:
                    raise ValueError(failure + " (unsupported CPIO archive header)")
                try:
                    mode = int(header[14:22], 16)
                    filesize = int(header[54:62], 16)
                    namesize = int(header[94:102], 16)
                except ValueError as error:
                    raise ValueError(failure) from error
                if namesize == 0 or namesize > CPIO_MAX_NAME_SIZE:
                    raise ValueError(failure + " (invalid CPIO entry name length)")
                raw_name = read_exact(stream, namesize)
                name_pad = (-(CPIO_HEADER_SIZE + namesize)) % 4
                if name_pad:
                    skip_exact(stream, name_pad)
                name = raw_name.rstrip(b"\x00").decode("utf-8", errors="replace")
                if name == "TRAILER!!!":
                    if mode != 0 or filesize != 0:
                        raise ValueError(failure + " (malformed CPIO trailer)")
                    saw_trailer = True
                    break
                if check_builder_paths and stat.S_ISREG(mode) and filesize >= len(ELF_MAGIC):
                    head = read_exact(stream, len(ELF_MAGIC))
                    rem = filesize - len(ELF_MAGIC)
                    if head == ELF_MAGIC:
                        matches = count_home_paths(stream, remaining=rem)
                        if matches:
                            findings.append(format_elf_finding(normalize_member_name(name), matches))
                    elif rem:
                        skip_exact(stream, rem)
                elif filesize:
                    skip_exact(stream, filesize)
                data_pad = (-filesize) % 4
                if data_pad:
                    skip_exact(stream, data_pad)
            while True:
                tail = stream.read(SCAN_CHUNK_BYTES)
                if not tail:
                    break
                if tail.strip(b"\x00"):
                    raise ValueError(failure + " (unexpected trailing data after CPIO trailer)")
        except (EOFError, OSError) as error:
            raise ValueError(failure) from error
    except BaseException:
        if proc.poll() is None:
            proc.kill()
        proc.stdout.close()
        proc.wait()
        raise
    proc.stdout.close()
    if proc.wait() or not saw_trailer:
        raise ValueError(failure)
    return findings


DEB_RE = re.compile(
    r"^irlume_([0-9]+\.[0-9]+\.[0-9]+(?:[+~.-][A-Za-z0-9.+-]*)?)_([A-Za-z0-9]+)\.deb$"
)
ARCH_KCM_RE = re.compile(
    r"^irlume-kcm-([0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.+~-]*)?)-([0-9]+)-x86_64\.pkg\.tar\.zst$"
)
ARCH_BASE_RE = re.compile(
    r"^irlume-([0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.+~-]*)?)-([0-9]+)-x86_64\.pkg\.tar\.zst$"
)
SBOM_RE = re.compile(
    r"^irlume-([0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.+~-]*)?)-sbom-([a-z0-9-]+)\.cdx\.json$"
)
VEX_RE = re.compile(
    r"^irlume-([0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.+~-]*)?)-vex\.json$"
)
RPM_RE = re.compile(
    r"^irlume-selinux-([0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.+~-]*)?)-([0-9][A-Za-z0-9._]*)\.rpm$"
)
CORE_VERSION_RE = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)")


def core_version(version):
    match = CORE_VERSION_RE.match(version)
    if match is None:
        raise ValueError(f"unparseable release version: {version}")
    return tuple(int(part) for part in match.groups())


def canonical_version(version):
    return version.replace("-", "").replace("~", "")


def classify_asset(name):
    match = DEB_RE.fullmatch(name)
    if match is not None:
        return {"format": "deb", "role": "deb", "version": match.group(1), "arch": match.group(2)}
    match = ARCH_KCM_RE.fullmatch(name)
    if match is not None:
        return {"format": "arch", "role": "arch-kcm", "version": match.group(1)}
    match = ARCH_BASE_RE.fullmatch(name)
    if match is not None:
        return {"format": "arch", "role": "arch-base", "version": match.group(1)}
    match = SBOM_RE.fullmatch(name)
    if match is not None:
        return {"format": "metadata", "role": "sbom", "version": match.group(1), "crate": match.group(2)}
    match = VEX_RE.fullmatch(name)
    if match is not None:
        return {"format": "metadata", "role": "vex", "version": match.group(1)}
    match = RPM_RE.fullmatch(name)
    if match is not None:
        return {"format": "rpm", "role": "rpm", "version": match.group(1)}
    raise ValueError(f"unsupported package: {name}")


def package_format(name):
    return classify_asset(name)["format"]


def verify_inventory(classified, required, require_metadata=True, allow_no_metadata=False):
    formats = {info["format"] for info in classified.values()}
    if not set(required) <= formats:
        raise ValueError("required package formats missing: " + ", ".join(sorted(set(required) - formats)))
    if require_metadata and "metadata" not in formats and not allow_no_metadata:
        raise ValueError(
            "no SBOM/VEX metadata assets in the manifest; every current release ships "
            "them (use --allow-no-metadata only for historical releases)"
        )
    if not classified:
        return

    canonical_versions = {canonical_version(info["version"]) for info in classified.values()}
    if len(canonical_versions) != 1:
        raw_versions = sorted({info["version"] for info in classified.values()})
        raise ValueError("mixed release versions in manifest: " + ", ".join(raw_versions))

    # Prefer a deb or metadata version as the display version (preserves hyphens on prereleases).
    release_ver = next(
        (info["version"] for info in classified.values() if info["format"] in {"deb", "metadata"}),
        next(iter(classified.values()))["version"],
    )
    ver_tuple = core_version(release_ver)

    if "deb" in required:
        if not any(info["role"] == "deb" and info["arch"] == "amd64" for info in classified.values()):
            raise ValueError(f"missing required Debian amd64 package: irlume_{release_ver}_amd64.deb")

    if "arch" in required:
        if not any(info["role"] == "arch-base" for info in classified.values()):
            raise ValueError(f"missing required Arch base package for {release_ver}")
        # The irlume-kcm split package shipped starting in v0.14.0.
        if ver_tuple >= (0, 14, 0) and not any(info["role"] == "arch-kcm" for info in classified.values()):
            raise ValueError(f"missing required Arch KCM package (irlume-kcm) for {release_ver}")

    sbom_crates = {info["crate"] for info in classified.values() if info["role"] == "sbom"}
    has_vex = any(info["role"] == "vex" for info in classified.values())
    allowed_crates = set(SHIPPED_CRATES)
    # Historical v0.14.0 through v0.17.0 releases carried sbom-kcm-arch.cdx.json (#1510).
    if (0, 14, 0) <= ver_tuple <= (0, 17, 0):
        allowed_crates.add("kcm-arch")
    unexpected_crates = sorted(sbom_crates - allowed_crates)
    if unexpected_crates:
        raise ValueError(
            "unexpected SBOM crate(s) for "
            + release_ver
            + ": "
            + ", ".join(unexpected_crates)
        )

    if require_metadata and not allow_no_metadata and ver_tuple >= (0, 13, 0):
        expected_crates = (
            SHIPPED_CRATES if ver_tuple >= (0, 17, 0) else HISTORICAL_PRE_PAM_VIEW_CRATES
        )
        missing_crates = [crate for crate in expected_crates if crate not in sbom_crates]
        if missing_crates:
            raise ValueError(
                "missing required SBOM asset(s): "
                + ", ".join(f"irlume-{release_ver}-sbom-{crate}.cdx.json" for crate in missing_crates)
            )
        if not has_vex:
            raise ValueError(f"missing required OpenVEX asset: irlume-{release_ver}-vex.json")


def verify(directory, key, fingerprint, required, require_metadata=True,
           allow_no_metadata=False, allow_builder_paths=False):
    directory = directory.resolve(strict=True)
    manifest = directory / "SHA256SUMS"
    signature = directory / "SHA256SUMS.asc"
    regular(manifest)
    regular(signature)
    with tempfile.TemporaryDirectory(prefix="irlume-release-key-") as home:
        gpg = ["gpg", "--homedir", home, "--batch"]
        command(gpg + ["--import", str(key.resolve(strict=True))], "release key import failed")
        status = command(gpg + ["--status-fd", "1", "--verify", str(signature), str(manifest)],
                         "signature verification failed")
        valid = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
        if not any(fingerprint in (fields[2], fields[-1]) for fields in valid):
            raise ValueError("signature verification failed: unexpected signer")

    packages = {}
    classified = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        match = LINE.fullmatch(line)
        if match is None:
            raise ValueError("invalid manifest line: require SHA256 and a plain package filename")
        digest, name = match.groups()
        if name in packages:
            raise ValueError(f"duplicate manifest entry: {name}")
        classified[name] = classify_asset(name)
        path = directory / name
        regular(path)
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != digest:
            raise ValueError(f"checksum mismatch: {name}")
        packages[name] = digest
    verify_inventory(classified, required, require_metadata=require_metadata,
                     allow_no_metadata=allow_no_metadata)

    for path in directory.iterdir():
        regular(path)
        if path.name in {"SHA256SUMS", "SHA256SUMS.asc"} or path.name.endswith(".intoto.jsonl"):
            continue
        if path.name not in packages:
            raise ValueError(f"unsigned asset: {path.name}")

    check_builder_paths = not allow_builder_paths
    builder_path_findings = []
    for name in sorted(packages):
        path = str(directory / name)
        failure = f"package structure check failed: {name}"
        kind = package_format(name)
        if kind == "metadata":
            # Check signed metadata as data, including SBOM graph integrity.
            # This is not full JSON Schema validation.
            try:
                doc = json.loads(Path(path).read_text(encoding="utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as e:
                raise ValueError(failure + f" (invalid JSON: {e})")
            if not isinstance(doc, dict):
                raise ValueError(failure + f" (top-level {type(doc).__name__}, expected object)")
            if name.endswith(".cdx.json"):
                try:
                    validate_sbom(doc)
                except ValueError as error:
                    raise ValueError(failure + f" ({error})") from error
            elif doc.get("@context") != "https://openvex.dev/ns":
                raise ValueError(failure + " (missing OpenVEX @context)")
            continue
        if kind == "deb":
            command(["dpkg-deb", "--info", path], failure)
            findings = inspect_tar_stream(
                ["dpkg-deb", "--fsys-tarfile", path],
                failure,
                check_builder_paths=check_builder_paths,
            )
        elif kind == "arch":
            findings = inspect_tar_stream(
                ["zstd", "-dc", "--", path],
                failure,
                require_arch_metadata=True,
                check_builder_paths=check_builder_paths,
            )
        else:
            command(["rpm", "-qip", path], failure)
            command(["rpm", "-qlp", path], failure)
            findings = inspect_rpm_stream(
                path,
                failure,
                check_builder_paths=check_builder_paths,
            )
        if findings:
            builder_path_findings.append((name, findings))
    if builder_path_findings:
        summary = "; ".join(f"{pkg}: {', '.join(items)}" for pkg, items in builder_path_findings)
        raise ValueError(
            f"builder home path found ({summary}); "
            "use --allow-builder-paths only for historical releases"
        )
    return packages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--key", type=Path, default=ROOT / ".github/release-signing-key.asc")
    parser.add_argument("--fingerprint", default=FINGERPRINT)
    parser.add_argument("--require", action="append", choices=["deb", "arch", "rpm"],
                        help="required format (repeatable); default: deb and arch; historical releases may use --require deb")
    parser.add_argument("--subjects", action="store_true", help="emit base64 SHA256 subjects after full verification")
    parser.add_argument("--allow-no-metadata", action="store_true",
                        help="permit a manifest without SBOM/VEX metadata assets "
                             "(historical releases predating the metadata policy only)")
    parser.add_argument("--allow-builder-paths", action="store_true",
                        help="permit /home/ builder paths in ELF binaries and Arch .BUILDINFO "
                             "(historical releases predating the clean-builder policy only)")
    args = parser.parse_args()
    try:
        packages = verify(args.directory, args.key, args.fingerprint,
                          args.require or ["deb", "arch"],
                          allow_no_metadata=args.allow_no_metadata,
                          allow_builder_paths=args.allow_builder_paths)
    except (ValueError, OSError, UnicodeError) as error:
        print(f"release verification failed: {error}", file=sys.stderr)
        return 1
    if args.subjects:
        subjects = "".join(f"{digest}  {name}\n" for name, digest in sorted(packages.items()))
        print(base64.b64encode(subjects.encode("ascii")).decode("ascii"))
    else:
        print(f"Verified signature, checksums, coverage and structure of {len(packages)} packages.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

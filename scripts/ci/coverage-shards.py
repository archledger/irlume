#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Pack and merge sharded cargo-llvm-cov artifacts across hosted CI jobs.

Each hosted coverage shard runs `cargo llvm-cov --no-report ...` against the
same pinned Rust 1.88.0 + llvm-tools-preview toolchain and workspace path.
This helper:

1. `pack`: merges the shard's `*.profraw` files with the exact `$LLVM_PROFDATA`
   binary from `setup-coverage-tools.sh`, discovers the exact workspace
   executable object files matching cargo-llvm-cov 0.9.1's `object_files()`
   rules (including both Cargo v1 and v2 `build/` layouts, deduplicating
   hard-linked/identical copies in favor of `deps/`), and writes
   `<shard>.profdata`, `<shard>-objects.tar.{zst,gz}`, and
   `<shard>.manifest.json`.
2. `merge`: validates the downloaded shard manifests (failing closed if any
   required shard is missing, duplicated, symlinked, or disagrees on object
   count), safely extracts each shard's object archive into a shard-scoped
   subdirectory `<target_dir>/debug/shards/<shard>` (rejecting traversal,
   dot-segments, symlinks, and non-regular files while preserving executable
   bits and deduplicating byte-identical objects across shards so distinct
   unhashed targets such as `deps/libpam_irlume.so` never overwrite each
   other), and merges all shard `.profdata` files into
   `<target_dir>/<workspace_name>.profdata` so `cargo llvm-cov report`
   produces the exact unified report and line floor.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


SHARD_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SKIP_DIRS = frozenset({"incremental", ".fingerprint", "fingerprint"})
SKIP_EXTS = frozenset({".d", ".rlib", ".rmeta"})
SKIP_SUFFIXES = (".cargo-lock", ".cargo-build-lock")


def file_stem_recursive(path: Path) -> str:
    """Match cargo-llvm-cov 0.9.1 `fs::file_stem_recursive`."""
    name = path.name
    while True:
        stem = Path(name).stem
        if stem == name:
            return name
        name = stem


def require_llvm_profdata() -> str:
    tool = os.environ.get("LLVM_PROFDATA", "").strip()
    if not tool:
        raise RuntimeError("LLVM_PROFDATA is not set; run setup-coverage-tools.sh first")
    path = Path(tool)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise RuntimeError(f"LLVM_PROFDATA is missing or not executable: {tool}")
    return tool


def load_workspace_metadata(repo_root: Path) -> dict:
    cargo = os.environ.get("CARGO", "cargo")
    proc = subprocess.run(
        [cargo, "metadata", "--no-deps", "--format-version", "1"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo metadata failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def workspace_name(metadata: dict) -> str:
    ws_root = metadata.get("workspace_root", "")
    return Path(ws_root).name or "default"


def pkg_hash_regex(metadata: dict) -> re.Pattern[str]:
    """Match cargo-llvm-cov 0.9.1 `report::pkg_hash_re` exactly."""
    member_ids = set(metadata.get("workspace_members", ()))
    names: set[str] = set()
    for pkg in metadata.get("packages", ()):
        if pkg.get("id") not in member_ids:
            continue
        names.add(pkg["name"])
        for target in pkg.get("targets", ()):
            names.add(target["name"])
    if not names:
        raise RuntimeError("cargo metadata returned no workspace package targets")
    alternatives = [
        "(?:-|_)".join(re.escape(part) for part in name.split("-"))
        for name in sorted(names)
    ]
    return re.compile(r"^(?:lib)?(?:" + "|".join(alternatives) + r")(?:-[0-9a-f]+)?$")


def is_build_script_binary(path: Path) -> bool:
    stem = path.stem
    return (
        stem in ("build-script-build", "build_script_build")
        or stem.startswith(("build_script_build-", "build-script-build-"))
    )


def is_object_file(path: Path, pkg_re: re.Pattern[str]) -> bool:
    if path.is_symlink():
        return False
    if path.suffix in SKIP_EXTS or path.name.endswith(SKIP_SUFFIXES):
        return False
    try:
        st = path.stat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o111) == 0:
        return False
    return bool(pkg_re.match(file_stem_recursive(path)))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def discover_object_files(debug_dir: Path, pkg_re: re.Pattern[str]) -> list[Path]:
    """Collect deduplicated workspace executables relative to `debug_dir`.

    Mirrors cargo-llvm-cov 0.9.1 `walk_target_dir` for both Cargo v1 (Rust 1.88)
    and Cargo v2 `build/` layouts (skipping build scripts and build-script
    `$OUT_DIR` directories while retaining non-build-script v2 `build/*/out`
    outputs). Cargo hard-links top-level binaries (`debug/irlumed`,
    `debug/libpam_irlume.so`) to `debug/deps/`; preferring `deps/` removes
    intra-shard duplicates while `cmd_merge` isolates shards under
    `debug/shards/<shard>` so distinct unhashed targets never collide.
    """
    if not debug_dir.is_dir():
        return []
    build_dir = debug_dir / "build"
    candidates: list[Path] = []
    for root, dirs, files in os.walk(debug_dir):
        root_path = Path(root)
        under_build = root_path == build_dir or build_dir in root_path.parents
        next_dirs: list[str] = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                continue
            if under_build and d == "out":
                is_v2_layout = (root_path / "fingerprint").exists()
                if is_v2_layout:
                    if (root_path / "run").exists():
                        continue
                else:
                    continue
            next_dirs.append(d)
        dirs[:] = next_dirs
        for fname in sorted(files):
            full = root_path / fname
            if under_build and is_build_script_binary(full):
                continue
            if is_object_file(full, pkg_re):
                candidates.append(full.relative_to(debug_dir))

    # Prefer paths under `deps/` first so hashed filenames win over unhashed aliases.
    candidates.sort(key=lambda rel: (0 if rel.parts and rel.parts[0] == "deps" else 1, rel.as_posix()))

    seen_inodes: set[tuple[int, int]] = set()
    seen_hashes: set[str] = set()
    selected: list[Path] = []
    for rel in candidates:
        full = debug_dir / rel
        st = full.stat()
        inode_key = (st.st_dev, st.st_ino)
        if inode_key in seen_inodes:
            continue
        file_hash = sha256_file(full)
        seen_inodes.add(inode_key)
        if file_hash in seen_hashes:
            continue
        seen_hashes.add(file_hash)
        selected.append(rel)

    selected.sort(key=lambda rel: rel.as_posix())
    return selected


def run_llvm_profdata_merge(llvm_profdata: str, inputs: list[Path], output: Path) -> None:
    if not inputs:
        raise RuntimeError("no profile inputs to merge")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as list_file:
        list_path = Path(list_file.name)
        for item in inputs:
            list_file.write(f"{item}\n")
    try:
        proc = subprocess.run(
            [llvm_profdata, "merge", "-sparse", "-f", str(list_path), "-o", str(output)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        list_path.unlink(missing_ok=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"llvm-profdata merge failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    if not output.is_file() or output.stat().st_size == 0:
        raise RuntimeError(f"llvm-profdata produced missing or empty output: {output}")


def _terminate_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def write_objects_archive(debug_dir: Path, rel_paths: list[Path], out_dir: Path, shard: str) -> str:
    for rel in rel_paths:
        posix = rel.as_posix()
        if not posix or posix.startswith("-") or "\n" in posix or "\x00" in posix:
            raise RuntimeError(f"unsafe relative object path for archiving: {posix!r}")

    zstd = shutil.which("zstd")
    if zstd:
        archive_name = f"{shard}-objects.tar.zst"
        archive_path = out_dir / archive_name
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as files_from:
            files_list = Path(files_from.name)
            for rel in rel_paths:
                files_from.write(f"{rel.as_posix()}\n")
        tar_proc: subprocess.Popen[bytes] | None = None
        zstd_proc: subprocess.Popen[bytes] | None = None
        try:
            with tempfile.TemporaryFile() as tar_err_file:
                tar_proc = subprocess.Popen(
                    [
                        "tar",
                        "-C",
                        str(debug_dir),
                        "-cf",
                        "-",
                        "--verbatim-files-from",
                        "--files-from",
                        str(files_list),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=tar_err_file,
                )
                assert tar_proc.stdout is not None
                zstd_proc = subprocess.Popen(
                    [zstd, "-q", "-f", "-3", "-T0", "-o", str(archive_path)],
                    stdin=tar_proc.stdout,
                    stderr=subprocess.PIPE,
                )
                tar_proc.stdout.close()
                _, zstd_err = zstd_proc.communicate()
                tar_rc = tar_proc.wait()
                tar_err_file.seek(0)
                tar_err = tar_err_file.read()
        except BaseException:
            _terminate_process(zstd_proc)
            if tar_proc is not None and tar_proc.stdout is not None:
                tar_proc.stdout.close()
            _terminate_process(tar_proc)
            raise
        finally:
            files_list.unlink(missing_ok=True)
        if tar_rc != 0:
            raise RuntimeError(f"tar failed (exit {tar_rc}): {tar_err.decode(errors='replace').strip()}")
        if zstd_proc.returncode != 0:
            raise RuntimeError(f"zstd failed (exit {zstd_proc.returncode}): {zstd_err.decode(errors='replace').strip()}")
        return archive_name

    archive_name = f"{shard}-objects.tar.gz"
    archive_path = out_dir / archive_name
    with tarfile.open(archive_path, "w:gz", compresslevel=1) as tf:
        for rel in rel_paths:
            tf.add(debug_dir / rel, arcname=rel.as_posix(), recursive=False)
    return archive_name


def validate_tar_member(member: tarfile.TarInfo) -> Path:
    name = member.name
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        raise RuntimeError(f"unsafe archive member path: {name!r}")
    raw = name.rstrip("/") if member.isdir() else name
    if not raw:
        raise RuntimeError(f"unsafe archive member path: {name!r}")
    raw_parts = raw.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        raise RuntimeError(f"unsafe archive member path traversal: {name!r}")
    if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
        raise RuntimeError(f"refusing non-regular archive member: {name!r}")
    rel = Path(*raw_parts)
    if not rel.parts:
        raise RuntimeError(f"unsafe archive member path: {name!r}")
    return rel


def _ensure_safe_extract_target(dest_root: Path, dest_resolved: Path, rel: Path) -> Path:
    current = dest_root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise RuntimeError(f"refusing to traverse or overwrite symlink: {current}")
    resolved = current.resolve()
    if not resolved.is_relative_to(dest_resolved):
        raise RuntimeError(f"archive member escapes destination root: {rel.as_posix()!r}")
    return current


def extract_objects_archive(
    archive_path: Path,
    dest_root: Path,
    seen_hashes: set[str] | None = None,
) -> tuple[int, int]:
    """Safely extract regular executable objects into `dest_root`.

    Returns `(archive_objects, retained_objects)`. When `seen_hashes` is
    provided, objects whose SHA-256 already appeared in an earlier shard are
    counted in `archive_objects` (so manifest object counts remain verifiable)
    but are not kept on disk.
    """
    if archive_path.is_symlink() or not archive_path.is_file() or archive_path.stat().st_size == 0:
        raise RuntimeError(f"missing, symlinked, or empty object archive: {archive_path}")

    dest_root.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_root.resolve()

    def extract_stream(tf: tarfile.TarFile) -> tuple[int, int]:
        archive_count = 0
        retained_count = 0
        seen_paths: set[Path] = set()
        for member in tf:
            rel = validate_tar_member(member)
            target = _ensure_safe_extract_target(dest_root, dest_resolved, rel)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if rel in seen_paths:
                raise RuntimeError(f"duplicate archive member path: {rel.as_posix()!r}")
            seen_paths.add(rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            _ensure_safe_extract_target(dest_root, dest_resolved, rel)
            src = tf.extractfile(member)
            if src is None:
                raise RuntimeError(f"could not read archive member: {member.name!r}")
            digest = hashlib.sha256()
            try:
                with src, target.open("wb") as dst:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                        dst.write(chunk)
            except BaseException:
                target.unlink(missing_ok=True)
                raise
            archive_count += 1
            file_hash = digest.hexdigest()
            if seen_hashes is not None and file_hash in seen_hashes:
                target.unlink(missing_ok=True)
                continue
            if seen_hashes is not None:
                seen_hashes.add(file_hash)
            target.chmod(0o755)
            retained_count += 1
        return archive_count, retained_count

    if archive_path.name.endswith(".tar.zst"):
        zstd = shutil.which("zstd")
        if not zstd:
            raise RuntimeError(f"zstd is required to unpack {archive_path.name}")
        proc: subprocess.Popen[bytes] | None = None
        with tempfile.TemporaryFile() as zstd_err_file:
            try:
                proc = subprocess.Popen(
                    [zstd, "-q", "-d", "-c", str(archive_path)],
                    stdout=subprocess.PIPE,
                    stderr=zstd_err_file,
                )
                assert proc.stdout is not None
                with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
                    counts = extract_stream(tf)
            except BaseException:
                if proc is not None and proc.stdout is not None:
                    proc.stdout.close()
                _terminate_process(proc)
                raise
            proc.stdout.close()
            rc = proc.wait()
            zstd_err_file.seek(0)
            err = zstd_err_file.read()
        if rc != 0:
            raise RuntimeError(f"zstd decompress failed (exit {rc}): {err.decode(errors='replace').strip()}")
        return counts

    if archive_path.name.endswith(".tar.gz"):
        with tarfile.open(archive_path, mode="r:gz") as tf:
            return extract_stream(tf)

    raise RuntimeError(f"unsupported archive format: {archive_path.name}")


def _validate_manifest_filename(value: object, shard: str, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value in (".", "..")
        or "/" in value
        or "\\" in value
        or "\x00" in value
    ):
        raise RuntimeError(f"invalid {field} entry in {shard} manifest: {value!r}")
    return value


def cmd_pack(args: argparse.Namespace) -> int:
    shard = args.shard
    if not SHARD_NAME_RE.match(shard):
        raise RuntimeError(f"invalid shard name: {shard!r}")

    repo_root = Path(args.repo_root).resolve()
    target_dir = Path(args.target_dir).resolve()
    out_dir = Path(args.out_dir).resolve()

    profraws = sorted(p for p in target_dir.glob("*.profraw") if p.is_file())
    if not profraws:
        if args.allow_empty:
            print(f"coverage-shards pack ({shard}): no .profraw files produced; skipping partial pack")
            return 0
        raise RuntimeError(f"no *.profraw files found in {target_dir}")

    metadata = load_workspace_metadata(repo_root)
    pkg_re = pkg_hash_regex(metadata)
    debug_dir = target_dir / "debug"
    objects = discover_object_files(debug_dir, pkg_re)
    if not objects:
        if args.allow_empty:
            print(f"coverage-shards pack ({shard}): no instrumented objects produced; skipping partial pack")
            return 0
        raise RuntimeError(f"no instrumented workspace objects found in {debug_dir}")

    llvm_profdata = require_llvm_profdata()

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    profdata_name = f"{shard}.profdata"
    profdata_path = out_dir / profdata_name
    run_llvm_profdata_merge(llvm_profdata, profraws, profdata_path)
    archive_name = write_objects_archive(debug_dir, objects, out_dir, shard)

    manifest = {
        "shard": shard,
        "profraw_count": len(profraws),
        "profdata": profdata_name,
        "profdata_bytes": profdata_path.stat().st_size,
        "objects_archive": archive_name,
        "objects_archive_bytes": (out_dir / archive_name).stat().st_size,
        "object_count": len(objects),
        "objects": [rel.as_posix() for rel in objects],
    }
    (out_dir / f"{shard}.manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"coverage-shards pack ({shard}): merged {len(profraws)} profraw -> "
        f"{profdata_name} ({manifest['profdata_bytes']} B), packed {len(objects)} objects -> "
        f"{archive_name} ({manifest['objects_archive_bytes']} B)"
    )
    return 0


def cmd_merge(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    shards_dir = Path(args.shards_dir).resolve()
    target_dir = Path(args.target_dir).resolve()
    llvm_profdata = require_llvm_profdata()

    required: list[str] = []
    if args.require_shards:
        required = [s.strip() for s in args.require_shards.split(",") if s.strip()]
        for shard in required:
            if not SHARD_NAME_RE.match(shard):
                raise RuntimeError(f"invalid required shard name: {shard!r}")

    manifests: dict[str, tuple[Path, dict]] = {}
    if shards_dir.is_dir():
        for manifest_path in sorted(shards_dir.rglob("*.manifest.json")):
            if manifest_path.is_symlink():
                raise RuntimeError(f"refusing symlinked shard manifest: {manifest_path}")
            if not manifest_path.resolve().is_relative_to(shards_dir):
                raise RuntimeError(f"shard manifest escapes shards dir: {manifest_path}")
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise RuntimeError(f"invalid shard manifest {manifest_path}: expected JSON object")
            shard = data.get("shard")
            if not isinstance(shard, str) or not SHARD_NAME_RE.match(shard):
                raise RuntimeError(f"invalid shard manifest {manifest_path}: bad shard {shard!r}")
            if shard in manifests:
                raise RuntimeError(f"duplicate coverage shard {shard!r} in {shards_dir}")
            manifests[shard] = (manifest_path.parent, data)

    missing = [shard for shard in required if shard not in manifests]
    if missing:
        raise RuntimeError(f"missing required coverage shard(s): {', '.join(missing)}")

    if not manifests:
        if args.allow_partial:
            print(f"coverage-shards merge: no shard manifests found in {shards_dir}")
            return 0
        raise RuntimeError(f"no coverage shard manifests found in {shards_dir}")

    # Start with a clean coverage target directory so stale binaries or profraw
    # files can never double-count changed lines (#906).
    debug_dir = target_dir / "debug"
    if debug_dir.exists():
        shutil.rmtree(debug_dir)
    for stale in list(target_dir.glob("*.profraw")) + list(target_dir.glob("*.profdata")):
        stale.unlink(missing_ok=True)
    debug_dir.mkdir(parents=True, exist_ok=True)

    profdata_inputs: list[Path] = []
    seen_hashes: set[str] = set()
    archive_total = 0
    retained_total = 0
    for shard in sorted(manifests):
        shard_dir, data = manifests[shard]
        shard_dir_resolved = shard_dir.resolve()
        profdata_rel = _validate_manifest_filename(data.get("profdata"), shard, "profdata")
        archive_rel = _validate_manifest_filename(data.get("objects_archive"), shard, "objects_archive")
        expected_count = data.get("object_count")
        if not isinstance(expected_count, int) or isinstance(expected_count, bool) or expected_count <= 0:
            raise RuntimeError(f"invalid object_count in {shard} manifest: {expected_count!r}")
        profdata_file = shard_dir / profdata_rel
        archive_file = shard_dir / archive_rel
        if profdata_file.is_symlink() or not profdata_file.resolve().is_relative_to(shard_dir_resolved):
            raise RuntimeError(f"refusing unsafe shard profdata path: {profdata_file}")
        if archive_file.is_symlink() or not archive_file.resolve().is_relative_to(shard_dir_resolved):
            raise RuntimeError(f"refusing unsafe shard archive path: {archive_file}")
        if not profdata_file.is_file() or profdata_file.stat().st_size == 0:
            raise RuntimeError(f"missing or empty shard profdata: {profdata_file}")
        profdata_inputs.append(profdata_file)
        # Extract into a shard-scoped subdirectory so unhashed cdylib/bin targets
        # (notably deps/libpam_irlume.so compiled with different feature sets)
        # never overwrite one another across shards while cargo-llvm-cov's
        # recursive WalkDir still discovers every unique object.
        shard_dest = debug_dir / "shards" / shard
        archive_count, retained_count = extract_objects_archive(
            archive_file, shard_dest, seen_hashes=seen_hashes
        )
        if archive_count != expected_count:
            raise RuntimeError(
                f"shard {shard!r} archive contained {archive_count} object(s), "
                f"manifest declared {expected_count}"
            )
        archive_total += archive_count
        retained_total += retained_count

    if retained_total == 0:
        raise RuntimeError("merged coverage shards retained zero object files")

    metadata = load_workspace_metadata(repo_root)
    ws_name = workspace_name(metadata)
    merged_profdata = target_dir / f"{ws_name}.profdata"
    run_llvm_profdata_merge(llvm_profdata, profdata_inputs, merged_profdata)

    deduped = archive_total - retained_total
    print(
        f"coverage-shards merge: merged {len(profdata_inputs)} shard(s) "
        f"({', '.join(sorted(manifests))}) -> {merged_profdata.name} "
        f"({merged_profdata.stat().st_size} B), kept {retained_total} unique object(s) "
        f"({deduped} cross-shard duplicate(s) skipped)"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    pack = sub.add_parser("pack", help="merge shard profraw and archive workspace objects")
    pack.add_argument("--shard", required=True, help="shard identifier (e.g. workspace)")
    pack.add_argument("--target-dir", default="target/llvm-cov-target")
    pack.add_argument("--out-dir", default="coverage-shard")
    pack.add_argument("--repo-root", default=".")
    pack.add_argument("--allow-empty", action="store_true")
    pack.set_defaults(func=cmd_pack)

    merge = sub.add_parser("merge", help="merge downloaded shards into cargo-llvm-cov target")
    merge.add_argument("--shards-dir", default="coverage-shards")
    merge.add_argument("--target-dir", default="target/llvm-cov-target")
    merge.add_argument("--repo-root", default=".")
    merge.add_argument("--require-shards", default="")
    merge.add_argument("--allow-partial", action="store_true")
    merge.set_defaults(func=cmd_merge)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except RuntimeError as exc:
        print(f"coverage-shards: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

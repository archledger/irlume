#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Offline stack-integrity and document-hygiene verifier for Book 2 Rung 4 (G1)."""

import argparse
import hashlib
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import lab_cio2  # noqa: E402

REPO_DEFAULT = Path(__file__).resolve().parents[3]
G1_PLAN_REL = Path("docs/superpowers/plans/2026-12-06-embedded-book2-native-backend-rung-4-g1.md")
G1_SPEC_REL = Path("docs/superpowers/specs/2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md")
PRE_G3Q_PLAN_REL = Path("docs/superpowers/plans/2026-12-07-embedded-book2-passive-inventory-and-pre-g3q.md")
PRE_G3Q_SPEC_REL = Path("docs/superpowers/specs/2026-12-07-embedded-book2-passive-inventory-and-observer-design.md")
DESIGN_SPEC_REL = Path("docs/superpowers/specs/2026-11-28-embedded-book2-native-backend-design.md")
BUILD_SCRIPT_REL = Path("scripts/research/1379-lab-discovery/build_discovery_guest.sh")
WORKFLOW_REL = Path(".github/workflows/book2-lab.yml")
PORT_PATCH_REL = Path("scripts/research/1379-lab-discovery/kernel/book2-lab-sim/cio2-port.patch")
INSTR_PATCH_REL = Path("scripts/research/1379-lab-discovery/kernel/book2-lab-sim/cio2-instrumentation.patch")

EXPECTED_UPSTREAM_PINS = {
    "linux": "988117cc1bb17338c586a4e21ade88b5397eac33",
    "libcamera": "df8e348d64b4932a0676256ed24f0da3ee9438bc",
    "surface-ir-camera": "0126416f472674c47f652f4062ca4e69db4e70a8",
}

EXPECTED_UPSTREAM_DIGESTS = {
    "linux:drivers/media/pci/intel/ipu3/ipu3-cio2.c": (
        "f546277812a23266eb94f1f84d1aa28d359009aaf815edf5c14829b560a7dccf"
    ),
    "linux:drivers/media/pci/intel/ipu3/ipu3-cio2.h": (
        "8e37d9781dddb39e405aaa21848e058917c8bed384e63cff67174b637503affc"
    ),
    "linux:drivers/media/i2c/ov7251.c": (
        "cf0f867e17e66ac87aa124b955f20d2915fee51baacd4ba67309de96e6806e75"
    ),
    "surface-ir-camera:kernel/backport/ov7251.c": (
        "eeab5cae8da15316b6ad17e5127fd2c95e9b15dd4705f506189b35a67b457a5c"
    ),
}
MANDATORY_UPSTREAM_DIGEST_KEYS = frozenset(EXPECTED_UPSTREAM_DIGESTS)
BACKPORT_OV7251_KEY = "surface-ir-camera:kernel/backport/ov7251.c"

LOCKED_STACK_DIRS = (
    "scripts/research/1379-lab-boot",
    "scripts/research/1379-lab-capture",
    "scripts/research/1379-lab-discovery",
)
LOCKED_STACK_EXACT = frozenset({".github/workflows/book2-lab.yml"})
HARNESS_EXCLUDED = frozenset({
    "scripts/research/1379-lab-discovery/verify_g1_stack.py",
    "scripts/research/1379-lab-discovery/test_verify_g1_stack.py",
})

# Core security-critical files audited line by line in G1 review Sections 2.3-2.5.
# In addition, check_stack_digests() dynamically locks every file under LOCKED_STACK_DIRS
# (excluding HARNESS_EXCLUDED and build/bytecode caches) plus LOCKED_STACK_EXACT.
MANDATORY_AUDITED_FILES = frozenset({
    "scripts/research/1379-lab-discovery/lab_cio2.py",
    "scripts/research/1379-lab-discovery/passive_inventory.py",
    "scripts/research/1379-lab-discovery/kernel-discovery.config",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/cio2-instrumentation.patch",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/cio2-port.patch",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_cio2_hw.c",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_hw.h",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_imgu.c",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_sensor.c",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_sim.c",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_log.c",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/book2_lab_log.h",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/Kconfig",
    "scripts/research/1379-lab-discovery/kernel/book2-lab-sim/Makefile",
    "scripts/research/1379-lab-discovery/libcamera/book2-lab.patch",
    "scripts/research/1379-lab-discovery/libcamera/lab_guard.h",
    "scripts/research/1379-lab-discovery/libcamera/lab_guard.cpp",
    "scripts/research/1379-lab-discovery/lab/lab_contract.h",
    "scripts/research/1379-lab-discovery/lab/lab_contract.cpp",
    "scripts/research/1379-lab-discovery/lab/discovery_requests.h",
    "scripts/research/1379-lab-discovery/rgb-helper/rgb_helper.cpp",
    "scripts/research/1379-lab-discovery/rgb-helper/rgb_helper_sandbox.h",
    "scripts/research/1379-lab-discovery/rgb-helper/rgb_helper_sandbox.cpp",
    "scripts/research/1379-lab-discovery/guest/discovery_supervisor.cpp",
    "scripts/research/1379-lab-discovery/contract/front.contract",
    "scripts/research/1379-lab-discovery/build_discovery_guest.sh",
    "scripts/research/1379-lab-boot/guest/cgroup_device.c",
    "scripts/research/1379-lab-capture/Cargo.toml",
    "scripts/research/1379-lab-capture/Cargo.lock",
    "scripts/research/1379-lab-capture/guards.py",
    "scripts/research/1379-lab-capture/examples/capture_worker.rs",
    "scripts/research/1379-lab-capture/examples/rgb_phase.rs",
    "scripts/research/1379-lab-capture/src/worker.rs",
    "scripts/research/1379-lab-capture/src/rgb_phase.rs",
    "scripts/research/1379-lab-capture/src/operation.rs",
    "scripts/research/1379-lab-capture/src/journal.rs",
    "scripts/research/1379-lab-capture/src/receipts.rs",
    "scripts/research/1379-lab-capture/src/ip3y.rs",
    "scripts/research/1379-lab-capture/src/ir/bind.rs",
    "scripts/research/1379-lab-capture/src/ir/burst.rs",
    "scripts/research/1379-lab-capture/src/ir/finish.rs",
    "scripts/research/1379-lab-capture/src/helper/spawn.rs",
    "scripts/research/1379-lab-capture/src/helper/memfd.rs",
    "scripts/research/1379-lab-capture/src/dev/sys.rs",
})

HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)((?:(?!\n[ \t]*\n).)+?)(?<!`)\1(?!`)", re.S)
LINK = re.compile(
    r"\[(?:[^\[\]]|\[[^\[\]]*\])*\]"
    r"\(\s*(<[^>\n]*>|(?:[^()\s]|\([^()\s]*\))+)"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)",
    re.S,
)
HEADING = re.compile(r"^ {0,3}#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$")
COMMENT = re.compile(r"<!--.*?-->", re.S)
AUTO_CLOSE_ISSUE = re.compile(r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?):?\s+#1379\b", re.I)
FORBIDDEN_SCRATCH_PREFIX = "/tmp/open" + "code"

REQUIRED_G1_MARKERS = (
    ("Part of #1379 reference", re.compile(r"Part of #1379\.")),
    (
        "non-authorization of Rung 5 / B12 / G3q / passive inventory / device access",
        re.compile(
            r"does\s+\*{0,2}not\*{0,2}[:\s\S]{0,180}authorize\s+Rung\s+5\s*\(B12\s*/\s*G3q\)"
            r"[\s\S]{0,80}passive\s+hardware\s+inventory[\s\S]{0,60}device\s+access",
            re.I,
        ),
    ),
    (
        "explicit absence of physical cutoff",
        re.compile(r"no\s+independent\s+physical\s+end-of-emission\s+cutoff", re.I),
    ),
    (
        "explicit absence of calibrated optical detector",
        re.compile(r"no\s+calibrated\s+independent\s+optical\s+detector", re.I),
    ),
    (
        "explicit non-contact with reporter",
        re.compile(r"(?:not|never|zero)[^\n]{0,60}contact(?:ing)?\s+(?:with\s+)?the\s+reporter", re.I),
    ),
    (
        "simulated results not hardware/optical evidence",
        re.compile(
            r"(?:never|not)[^\n]{0,200}hardware\s+behavior[^\n]{0,120}optical",
            re.I,
        ),
    ),
)

REQUIRED_SPEC_MARKERS = (
    ("G1 item #1 threaded-only lab settlement", re.compile(r"SETTLED\s+BY\s+CONSTRUCTION\s*\(threaded\s+IPA\s+only\)")),
    ("G1 item #1 reporter build indeterminate", re.compile(r"INDETERMINATE\s+offline")),
    ("G1 item #2 receiver readback negative verdict", re.compile(r"Settlement\s+verdict:\s+NO\.")),
    ("CIO2_REG_CSIRX_STATUS", re.compile(r"\bCIO2_REG_CSIRX_STATUS\b")),
    ("CIO2_REG_MIPIBE_STATUS", re.compile(r"\bCIO2_REG_MIPIBE_STATUS\b")),
    ("CIO2_REG_MIPIBE_PKT_STALL_STATUS", re.compile(r"\bCIO2_REG_MIPIBE_PKT_STALL_STATUS\b")),
    ("CIO2_REG_SENSOR_ACTIVE", re.compile(r"\bCIO2_REG_SENSOR_ACTIVE\b")),
    ("CIO2_PBM_FOPN_FRAMEOPEN", re.compile(r"\bCIO2_PBM_FOPN_FRAMEOPEN\b")),
    ("Hunk 18 book2_lab_media_ops real-kernel prohibition", re.compile(r"MUST\s+NEVER\s+link\s+`book2_lab_log\.c`")),
    ("dw9719 ancillary link residual", re.compile(r"MEDIA_LNK_FL_ANCILLARY_LINK")),
)

REQUIRED_PRE_G3Q_MARKERS = (
    ("Part of #1379 reference", re.compile(r"Part of #1379\.")),
    ("read-only O_RDONLY passive inventory invariant", re.compile(r"\bO_RDONLY\b")),
    ("explicit absence of physical cutoff", re.compile(r"no\s+independent\s+physical\s+end-of-emission\s+cutoff", re.I)),
    ("explicit absence of calibrated optical detector", re.compile(r"no\s+calibrated\s+independent\s+optical\s+detector", re.I)),
    (
        "explicit negative non-authorization of Rung 5, passive inventory, device access, and reporter contact",
        re.compile(
            r"\*{0,2}does\s+\*{0,2}not\*{0,2}:?\s*(?:authorize|\n\s*\n?\s*-\s+authorize)\s+Rung\s+5\s*\(B12\s*/\s*G3q\)"
            r"[\s\S]{0,160}passive\s+hardware\s+inventory[\s\S]{0,120}device\s+access"
            r"[\s\S]{0,600}contact(?:ing)?\s+the\s+reporter",
            re.I,
        ),
    ),
)

CLAUSE_BOUNDARY = re.compile(
    r"[.;:,\n(]|\b(?:but|however|yet|although|though|whereas|while)\b",
    re.I,
)
NEGATION_TOKEN = re.compile(r"\b(?:no|not|never|neither|without)\b", re.I)

PROHIBITED_OVERCLAIMS = (
    ("G1 authorizes B12/G3q/G2/device access", re.compile(
        r"\bG1\s+(?:authorizes|approves|satisfies|grants)\s+(?:Rung\s+5|B12|G3q|G2|device\s+access|passive\s+inventory)\b",
        re.I,
    )),
    ("cutoff exists or verified", re.compile(
        r"\b(?:independent\s+)?(?:physical\s+)?(?:end-of-emission\s+)?cutoff\s+(?:exists|is\s+verified|is\s+ready)\b",
        re.I,
    )),
    ("calibrated optical detector exists or verified", re.compile(
        r"\bcalibrated\s+(?:independent\s+)?optical\s+detector\s+(?:exists|is\s+qualified|is\s+verified|is\s+ready)\b",
        re.I,
    )),
    ("simulated proof establishes hardware or optical OFF", re.compile(
        r"\bsimulated\s+(?:lab|proof|tests?|results?)\s+(?:proves?|establishes?)\s+(?:real\s+)?(?:hardware|optical\s+OFF|G2)\b",
        re.I,
    )),
)


def _find_overclaim(text: str, pattern: re.Pattern[str]) -> str | None:
    """Return the matched overclaim text unless negated earlier in the same local clause."""
    for match in pattern.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        prefix = text[line_start:match.start()]
        local_clause = CLAUSE_BOUNDARY.split(prefix)[-1]
        if NEGATION_TOKEN.search(local_clause):
            continue
        return match.group(0)
    return None


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _clean_git_env(ceiling: Path | None = None) -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    if os.environ.get("HOME"):
        env["HOME"] = os.environ["HOME"]
    if ceiling is not None:
        env["GIT_CEILING_DIRECTORIES"] = str(ceiling)
    return env


def parse_marked_table(text: str, marker_name: str) -> tuple[list[list[str]], list[str]]:
    """Parse a Markdown table bounded by <!-- marker_name:start --> and <!-- marker_name:end -->."""
    start_tag = f"<!-- {marker_name}:start -->"
    end_tag = f"<!-- {marker_name}:end -->"
    if text.count(start_tag) != 1 or text.count(end_tag) != 1:
        return [], [f"expected exactly one {start_tag} and {end_tag} block"]
    before, rest = text.split(start_tag, 1)
    if end_tag not in rest:
        return [], [f"{end_tag} appears before {start_tag}"]
    body = rest.split(end_tag, 1)[0]
    raw_lines = [line.strip() for line in body.splitlines() if line.strip()]
    table_lines = [line for line in raw_lines if line.startswith("|") and line.endswith("|")]
    if len(table_lines) < 3:
        return [], [f"marked table {marker_name} has fewer than 3 pipe-delimited lines"]
    rows = []
    for line in table_lines[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        rows.append(cells)
    if not rows:
        return [], [f"marked table {marker_name} has no data rows"]
    return rows, []


def _extract_shell_pin(text: str, var_name: str) -> str | None:
    match = re.search(rf"^\s*(?:readonly\s+)?{re.escape(var_name)}=([0-9a-f]{{40}})\s*$", text, re.M)
    return match.group(1) if match else None


def check_upstream_pins(repo: Path, spec_path: Path | None = None) -> tuple[dict[str, str], list[str]]:
    """Verify pinned upstream SHAs and upstream file digest entries in the G1 review spec."""
    spec = spec_path or (repo / G1_SPEC_REL)
    findings: list[str] = []
    text = spec.read_text(encoding="utf-8")

    pin_rows, errs = parse_marked_table(text, "g1-upstream-pins")
    findings.extend(errs)
    recorded_pins: dict[str, str] = {}
    for row in pin_rows:
        if len(row) < 3:
            findings.append(f"g1-upstream-pins malformed row: {row!r}")
            continue
        name, sha = row[0], row[2]
        if name in recorded_pins:
            findings.append(f"g1-upstream-pins duplicate component: {name}")
        if not HEX40.fullmatch(sha):
            findings.append(f"g1-upstream-pins invalid 40-hex SHA for {name}: {sha!r}")
        recorded_pins[name] = sha

    for name, expected_sha in EXPECTED_UPSTREAM_PINS.items():
        actual = recorded_pins.get(name)
        if actual != expected_sha:
            findings.append(f"g1-upstream-pins mismatch for {name}: expected {expected_sha}, got {actual!r}")
    extra = sorted(set(recorded_pins) - set(EXPECTED_UPSTREAM_PINS))
    if extra:
        findings.append(f"g1-upstream-pins unexpected entries: {extra}")

    for rel in (BUILD_SCRIPT_REL, WORKFLOW_REL):
        path = repo / rel
        if not path.is_file():
            findings.append(f"missing pin-source file: {rel}")
            continue
        src_text = path.read_text(encoding="utf-8")
        for key, var_name in (("linux", "linux_pin"), ("libcamera", "libcamera_pin")):
            found = _extract_shell_pin(src_text, var_name)
            if found != EXPECTED_UPSTREAM_PINS[key]:
                findings.append(
                    f"{rel}: {var_name} is {found!r}, expected {EXPECTED_UPSTREAM_PINS[key]}"
                )

    digest_rows, errs = parse_marked_table(text, "g1-upstream-digests")
    findings.extend(errs)
    upstream_digests: dict[str, str] = {}
    for row in digest_rows:
        if len(row) != 2:
            findings.append(f"g1-upstream-digests malformed row: {row!r}")
            continue
        key, digest = row
        if key in upstream_digests:
            findings.append(f"g1-upstream-digests duplicate key: {key}")
        if not HEX64.fullmatch(digest):
            findings.append(f"g1-upstream-digests invalid SHA-256 for {key}: {digest!r}")
        upstream_digests[key] = digest

    missing_upstream = sorted(MANDATORY_UPSTREAM_DIGEST_KEYS - set(upstream_digests))
    if missing_upstream:
        findings.append(f"g1-upstream-digests missing mandatory entries: {missing_upstream}")
    extra_upstream = sorted(set(upstream_digests) - MANDATORY_UPSTREAM_DIGEST_KEYS)
    if extra_upstream:
        findings.append(f"g1-upstream-digests unexpected entries: {extra_upstream}")
    for key, expected_digest in sorted(EXPECTED_UPSTREAM_DIGESTS.items()):
        actual_digest = upstream_digests.get(key)
        if actual_digest is not None and actual_digest != expected_digest:
            findings.append(
                f"g1-upstream-digests mismatch for {key}: expected {expected_digest}, got {actual_digest!r}"
            )

    return upstream_digests, findings


def check_backport_ov7251(
    backport_path: Path | None,
    upstream_digests: dict[str, str] | None = None,
) -> list[str]:
    """Verify an optional local copy of surface-ir-camera kernel/backport/ov7251.c against its pinned SHA-256."""
    if backport_path is None:
        return []
    target = Path(backport_path)
    if not target.is_file():
        return [f"backport ov7251 file does not exist: {target}"]
    expected = (upstream_digests or EXPECTED_UPSTREAM_DIGESTS).get(
        BACKPORT_OV7251_KEY, EXPECTED_UPSTREAM_DIGESTS[BACKPORT_OV7251_KEY]
    )
    actual = _sha256_file(target)
    if actual != expected:
        return [
            f"backport ov7251 drift for {target}: expected {expected}, actual {actual}"
        ]
    return []


def discover_lab_stack_files(repo: Path) -> set[str]:
    """Return every tracked/present lab stack file under LOCKED_STACK_DIRS plus LOCKED_STACK_EXACT.

    Excludes only the verification harness itself (HARNESS_EXCLUDED) and reproducible
    bytecode/Cargo target caches (__pycache__, 1379-lab-capture/target, *.pyc).
    """
    repo_resolved = repo.resolve()
    discovered: set[str] = set()
    for rel_dir in LOCKED_STACK_DIRS:
        base = repo_resolved / rel_dir
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not (path.is_file() or path.is_symlink()):
                continue
            rel_parts = path.relative_to(repo_resolved).parts
            if (
                "__pycache__" in rel_parts
                or rel_parts[:4] == ("scripts", "research", "1379-lab-capture", "target")
                or path.suffix == ".pyc"
            ):
                continue
            rel = path.relative_to(repo_resolved).as_posix()
            if rel in HARNESS_EXCLUDED:
                continue
            discovered.add(rel)
    for exact in LOCKED_STACK_EXACT:
        exact_path = repo_resolved / exact
        if exact_path.is_file() or exact_path.is_symlink():
            discovered.add(exact)
    return discovered


def check_stack_digests(repo: Path, spec_path: Path | None = None) -> list[str]:
    """Verify g1-stack-digests locks the complete lab stack and matches every file byte for byte."""
    spec = spec_path or (repo / G1_SPEC_REL)
    text = spec.read_text(encoding="utf-8")
    rows, findings = parse_marked_table(text, "g1-stack-digests")
    seen: set[str] = set()
    repo_resolved = repo.resolve()
    discovered = discover_lab_stack_files(repo_resolved)
    allowed_scope = discovered | MANDATORY_AUDITED_FILES | LOCKED_STACK_EXACT

    for row in rows:
        if len(row) != 3:
            findings.append(f"g1-stack-digests malformed row: {row!r}")
            continue
        rel_path, _, expected = row
        if rel_path in seen:
            findings.append(f"g1-stack-digests duplicate path: {rel_path}")
            continue
        seen.add(rel_path)
        if not HEX64.fullmatch(expected):
            findings.append(f"g1-stack-digests invalid SHA-256 for {rel_path}: {expected!r}")
            continue
        if rel_path.startswith("/") or ".." in Path(rel_path).parts:
            findings.append(f"g1-stack-digests illegal path: {rel_path}")
            continue
        if rel_path not in allowed_scope:
            findings.append(f"g1-stack-digests unexpected entry outside locked stack scope: {rel_path}")
            continue
        rel_parts = Path(rel_path).parts
        if any(repo_resolved.joinpath(*rel_parts[:i]).is_symlink() for i in range(1, len(rel_parts) + 1)):
            findings.append(f"g1-stack-digests symlink forbidden: {rel_path}")
            continue
        full = (repo_resolved / rel_path).resolve()
        if not full.is_relative_to(repo_resolved) or not full.is_file():
            findings.append(f"g1-stack-digests missing file: {rel_path}")
            continue
        actual = _sha256_file(full)
        if actual != expected:
            findings.append(
                f"g1-stack-digests drift for {rel_path}: recorded {expected}, actual {actual}"
            )

    missing_core = sorted(MANDATORY_AUDITED_FILES - seen)
    for rel_path in missing_core:
        findings.append(f"g1-stack-digests missing mandatory audited file: {rel_path}")

    unlisted = sorted((discovered | LOCKED_STACK_EXACT) - seen - set(missing_core))
    for rel_path in unlisted:
        findings.append(f"g1-stack-digests unlisted lab stack file on disk: {rel_path}")

    return findings


def check_cio2_patch(
    repo: Path,
    linux_dir: Path | None = None,
    upstream_digests: dict[str, str] | None = None,
    port_patch: Path | None = None,
    instr_patch: Path | None = None,
) -> list[str]:
    """Verify cio2-port.patch and cio2-instrumentation.patch offline and against pinned Linux when given."""
    findings: list[str] = []
    port = port_patch or (repo / PORT_PATCH_REL)
    instr = instr_patch or (repo / INSTR_PATCH_REL)

    try:
        patch_problems = lab_cio2.check_patches(port=port, instrumentation=instr)
        findings.extend(f"lab_cio2 check: {p}" for p in patch_problems)
    except (lab_cio2.LabError, OSError) as err:
        findings.append(f"lab_cio2 check error: {err}")

    if linux_dir is None:
        return findings

    linux_dir = Path(linux_dir)
    if not linux_dir.is_dir():
        findings.append(f"IRLUME_LAB_LINUX directory does not exist: {linux_dir}")
        return findings

    if not (linux_dir / ".git").exists():
        findings.append(f"pinned Linux path is not a git checkout (missing .git): {linux_dir}")
    else:
        head = subprocess.run(
            ("git", "-C", str(linux_dir), "rev-parse", "HEAD"),
            capture_output=True, text=True, env=_clean_git_env(), timeout=15,
        )
        if head.returncode != 0:
            findings.append(f"git rev-parse failed in {linux_dir}: {head.stderr.strip()}")
        elif head.stdout.strip() != EXPECTED_UPSTREAM_PINS["linux"]:
            findings.append(
                f"linux HEAD mismatch: expected {EXPECTED_UPSTREAM_PINS['linux']}, got {head.stdout.strip()}"
            )
        status = subprocess.run(
            ("git", "-C", str(linux_dir), "status", "--porcelain"),
            capture_output=True, text=True, env=_clean_git_env(), timeout=15,
        )
        if status.returncode != 0:
            findings.append(f"git status --porcelain failed in {linux_dir}: {status.stderr.strip()}")
        elif status.stdout.strip():
            first_line = status.stdout.splitlines()[0]
            findings.append(f"linux checkout is not clean in {linux_dir}: {first_line}")

    if upstream_digests:
        for key, expected in sorted(upstream_digests.items()):
            if not key.startswith("linux:"):
                continue
            rel = key.removeprefix("linux:")
            target = linux_dir / rel
            if not target.is_file():
                findings.append(f"pinned Linux file missing: {target}")
                continue
            actual = _sha256_file(target)
            if actual != expected:
                findings.append(
                    f"pinned Linux drift for {rel}: recorded {expected}, actual {actual}"
                )

    cio2_src = linux_dir / lab_cio2.DRIVER_DIR
    for name in lab_cio2.FILES:
        if not (cio2_src / name).is_file():
            findings.append(f"pinned Linux file missing: {cio2_src / name}")
            return findings

    with tempfile.TemporaryDirectory(prefix="verify-g1-cio2-") as tmp:
        tmp_root = Path(tmp)
        apply_dir = tmp_root / "git-apply"
        apply_dir.mkdir()
        for name in lab_cio2.FILES:
            shutil.copy2(cio2_src / name, apply_dir / name)
        run = subprocess.run(
            ("git", "apply", "--check", str(instr.resolve())),
            cwd=apply_dir, capture_output=True, text=True, env=_clean_git_env(ceiling=tmp_root), timeout=30,
        )
        if run.returncode != 0:
            findings.append(
                f"git apply --check failed for {instr.name} on pristine Linux: "
                f"{(run.stdout + run.stderr).strip()}"
            )

        pristine_dir = tmp_root / "pristine"
        try:
            lab_cio2.check_pristine(linux_dir, pristine_dir, instrumentation=instr)
        except (lab_cio2.LabError, OSError, subprocess.SubprocessError) as err:
            findings.append(f"lab_cio2 check-pristine failed: {err}")

        materialized_dir = tmp_root / "materialized"
        materialized_dir.mkdir()
        try:
            lab_cio2.materialize(linux_dir, materialized_dir, port=port, instrumentation=instr)
        except (lab_cio2.LabError, OSError, subprocess.SubprocessError) as err:
            findings.append(f"lab_cio2 materialize failed: {err}")

    return findings


def _strip_fences_and_comments(text: str) -> str:
    text = COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    out: list[str] = []
    fence: str | None = None
    for line in text.splitlines():
        match = FENCE.match(line)
        if fence is None:
            if match:
                fence = match.group(1)
                out.append("")
            else:
                out.append(line)
            continue
        if match and match.group(1)[0] == fence[0] and len(match.group(1)) >= len(fence) and not match.group(2).strip():
            fence = None
        out.append("")
    return "\n".join(out)


def _github_slug(heading_text: str) -> str:
    plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading_text)
    plain = plain.replace("`", "")
    plain = plain.strip().lower()
    out_chars: list[str] = []
    for ch in plain:
        if ch.isalnum() or ch in (" ", "-", "_"):
            out_chars.append(ch)
    return "".join(out_chars).replace(" ", "-")


def _heading_anchors(text: str) -> set[str]:
    prose = _strip_fences_and_comments(text)
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    for line in prose.splitlines():
        match = HEADING.match(line)
        if not match:
            continue
        base = _github_slug(match.group(1))
        if not base:
            continue
        idx = counts.get(base, 0)
        counts[base] = idx + 1
        anchors.add(base if idx == 0 else f"{base}-{idx}")
    return anchors


def _check_relative_links(repo: Path, doc_path: Path) -> list[str]:
    findings: list[str] = []
    repo_resolved = repo.resolve()
    rel_doc = doc_path.resolve().relative_to(repo_resolved).as_posix()
    doc_dir = posixpath.dirname(rel_doc)
    text = doc_path.read_text(encoding="utf-8")
    prose = _strip_fences_and_comments(text)
    no_code = CODE_SPAN.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), prose)
    anchor_cache: dict[Path, set[str]] = {}

    for match in LINK.finditer(no_code):
        raw_target = match.group(1).strip("<>")
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", raw_target):
            continue
        line_no = no_code.count("\n", 0, match.start()) + 1
        path_part, _, frag = raw_target.partition("#")
        path_part = unquote(path_part.split("?", 1)[0])
        if not path_part:
            target_file = doc_path.resolve()
        else:
            joined = posixpath.normpath(
                path_part.lstrip("/") if path_part.startswith("/") else posixpath.join(doc_dir, path_part)
            )
            if joined == ".." or joined.startswith("../"):
                findings.append(f"{rel_doc}:{line_no}: link target leaves repository: {raw_target}")
                continue
            target_file = (repo_resolved / joined).resolve()
            if not target_file.is_relative_to(repo_resolved) or not target_file.exists():
                findings.append(f"{rel_doc}:{line_no}: broken link target: {raw_target}")
                continue
        if frag and target_file.is_file() and target_file.suffix.lower() == ".md":
            anchors = anchor_cache.get(target_file)
            if anchors is None:
                anchors = _heading_anchors(target_file.read_text(encoding="utf-8"))
                anchor_cache[target_file] = anchors
            if frag not in anchors:
                findings.append(f"{rel_doc}:{line_no}: broken heading anchor #{frag} in {raw_target}")
    return findings


def check_g1_documents(
    repo: Path,
    plan_path: Path | None = None,
    spec_path: Path | None = None,
    design_path: Path | None = None,
    pre_g3q_plan_path: Path | None = None,
    pre_g3q_spec_path: Path | None = None,
) -> list[str]:
    """Verify G1 and Pre-G3q plans, review/observer specs, and design spec hygiene, links, and anti-goal markers."""
    plan = plan_path or (repo / G1_PLAN_REL)
    spec = spec_path or (repo / G1_SPEC_REL)
    pre_g3q_plan = pre_g3q_plan_path or (repo / PRE_G3Q_PLAN_REL)
    pre_g3q_spec = pre_g3q_spec_path or (repo / PRE_G3Q_SPEC_REL)
    design = design_path or (repo / DESIGN_SPEC_REL)
    findings: list[str] = []

    for doc in (plan, spec, pre_g3q_plan, pre_g3q_spec, design):
        if not doc.is_file():
            findings.append(f"missing required document: {doc}")
            continue
        text = doc.read_text(encoding="utf-8")
        rel = doc.resolve().relative_to(repo.resolve()).as_posix()
        if "\u2014" in text:
            findings.append(f"{rel}: contains forbidden U+2014 em-dash")
        if FORBIDDEN_SCRATCH_PREFIX in text:
            findings.append(f"{rel}: contains forbidden scratch path prefix")
        if match := AUTO_CLOSE_ISSUE.search(text):
            findings.append(f"{rel}: contains forbidden issue-closing phrase: {match.group(0)!r}")
        for label, pattern in PROHIBITED_OVERCLAIMS:
            if hit := _find_overclaim(text, pattern):
                findings.append(f"{rel}: prohibited overclaim ({label}): {hit!r}")
        findings.extend(_check_relative_links(repo, doc))

    for doc in (plan, spec):
        if not doc.is_file():
            continue
        prose = _strip_fences_and_comments(doc.read_text(encoding="utf-8"))
        rel = doc.resolve().relative_to(repo.resolve()).as_posix()
        for label, pattern in REQUIRED_G1_MARKERS:
            if not pattern.search(prose):
                findings.append(f"{rel}: missing required G1 safety/scope marker: {label}")

    for doc in (pre_g3q_plan, pre_g3q_spec):
        if not doc.is_file():
            continue
        prose = _strip_fences_and_comments(doc.read_text(encoding="utf-8"))
        rel = doc.resolve().relative_to(repo.resolve()).as_posix()
        for label, pattern in REQUIRED_PRE_G3Q_MARKERS:
            if not pattern.search(prose):
                findings.append(f"{rel}: missing required Pre-G3q safety/scope marker: {label}")

    if spec.is_file():
        spec_text = spec.read_text(encoding="utf-8")
        rel_spec = spec.resolve().relative_to(repo.resolve()).as_posix()
        for label, pattern in REQUIRED_SPEC_MARKERS:
            if not pattern.search(spec_text):
                findings.append(f"{rel_spec}: missing required G1 review content: {label}")

    if design.is_file():
        design_text = design.read_text(encoding="utf-8")
        rel_design = design.resolve().relative_to(repo.resolve()).as_posix()
        if "2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md" not in design_text:
            findings.append(f"{rel_design}: does not link the Rung 4 (G1) review spec")
        if "2026-12-07-embedded-book2-passive-inventory-and-observer-design.md" not in design_text:
            findings.append(f"{rel_design}: does not link the Pre-G3q passive-inventory/observer spec")
        if "neither of the last two exists today" not in design_text:
            findings.append(f"{rel_design}: Rung 5 missing-cutoff/detector gate text was altered")

    return findings


def verify_all(
    repo: Path,
    linux_dir: Path | None = None,
    backport_ov7251: Path | None = None,
) -> list[str]:
    """Run all G1 stack-integrity, patch, and document-hygiene checks."""
    upstream_digests, findings = check_upstream_pins(repo)
    findings.extend(check_stack_digests(repo))
    findings.extend(check_cio2_patch(repo, linux_dir=linux_dir, upstream_digests=upstream_digests))
    findings.extend(check_backport_ov7251(backport_ov7251, upstream_digests=upstream_digests))
    findings.extend(check_g1_documents(repo))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--repo", type=Path, default=REPO_DEFAULT, help="Repository root path.")
    parser.add_argument(
        "--linux",
        type=Path,
        default=None,
        help="Optional read-only path to pinned Linux 988117cc checkout (defaults to IRLUME_LAB_LINUX when set).",
    )
    parser.add_argument(
        "--backport-ov7251",
        type=Path,
        default=None,
        help=(
            "Optional read-only path to local surface-ir-camera kernel/backport/ov7251.c "
            "(defaults to IRLUME_LAB_BACKPORT_OV7251 when set)."
        ),
    )
    args = parser.parse_args(argv)
    linux_dir = args.linux
    if linux_dir is None:
        env_linux = os.environ.get("IRLUME_LAB_LINUX")
        if env_linux:
            linux_dir = Path(env_linux)
    backport_ov7251 = args.backport_ov7251
    if backport_ov7251 is None:
        env_backport = os.environ.get("IRLUME_LAB_BACKPORT_OV7251")
        if env_backport:
            backport_ov7251 = Path(env_backport)
    findings = verify_all(
        args.repo.resolve(),
        linux_dir=linux_dir,
        backport_ov7251=backport_ov7251,
    )
    if findings:
        for item in findings:
            print(f"G1 VERIFY FAIL: {item}", file=sys.stderr)
        return 1
    scope = f"with pinned Linux ({linux_dir})" if linux_dir is not None else "offline (IRLUME_LAB_LINUX unset)"
    locked_count = len(discover_lab_stack_files(args.repo.resolve()))
    print(
        f"G1 stack-integrity verification passed "
        f"({locked_count} locked stack files, {len(MANDATORY_AUDITED_FILES)} core line-audited, {scope})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

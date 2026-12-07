"""Rung 3 CI runner helper for the Book 2 lab subset on hosted Ubuntu 24.04 TCG."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "1379-lab-boot"))

import run_discovery  # noqa: E402
import run_guest  # noqa: E402


# Defined 15-case TCG regression subset covering B03, Stage A, Stage B, and Stage C.
# Executed once each as a regression guard; two-round proof remains the local exact-head run.
CI_CASES = (
    # B03 discovery and reservation guards
    "stock-baseline",
    "lab-front",
    "worker-cgroup-sibling",
    # Stage A ported CIO2 and modeled ImgU streaming
    "stream-ir",
    "halt-never",
    "imgu-pipe",
    # Stage B RGB helper and sandbox boundaries
    "rgb-burst",
    "rgb-ctrl-unlisted",
    "rgb-cfg-imgu-fmt-refused",
    # Stage C full-operation handover, holds, and rear-sensor isolation
    "op-ir-rgb-ir-armed",
    "op-rgb-ir-rgb-armed",
    "op-ir-ports-busy",
    "op-ir-disarm-fail",
    "op-ir-frame-stall",
    "op-worker-cgroup-rear-denied",
)

NONCE_LINE = re.compile(r"^([0-9a-f]{32}) (\S+)$")
DISTRO_PKGS = (
    "qemu-system-x86",
    "gcc",
    "g++",
    "libgnutls28-dev",
    "libyaml-dev",
    "bubblewrap",
    "ninja-build",
    "pkg-config",
)
ARCH_PKGS = ("qemu-system-x86", "gcc", "gnutls", "libyaml", "bubblewrap", "ninja", "pkgconf")


def _first_line(argv: tuple[str, ...]) -> str:
    try:
        out = subprocess.run(
            argv, check=True, capture_output=True, text=True, timeout=15,
        ).stdout.splitlines()
        return out[0] if out else "(empty)"
    except (OSError, subprocess.SubprocessError) as error:
        return f"(unavailable: {error})"


def collect_env_report(meson_bin: Path | None = None) -> str:
    """Return a concise environment report naming QEMU accelerator and pinned tool versions."""
    lines = ["## Book 2 Lab CI Environment"]
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        for raw in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if raw.startswith(("PRETTY_NAME=", "VERSION_ID=")):
                lines.append(f"- OS `{raw}`")
    lines.append(f"- Kernel `{_first_line(('uname', '-srm'))}`")
    lines.append("- QEMU machine flags: `-machine q35,accel=tcg`")
    kvm_dev = Path("/dev/kvm")
    kvm_state = "present" if kvm_dev.exists() else "absent (expected on hosted runner)"
    lines.append(f"- `/dev/kvm`: {kvm_state}")

    tools: list[tuple[str, tuple[str, ...]]] = [
        ("qemu-system-x86_64", (run_guest.QEMU, "--version")),
        ("gcc", ("gcc", "--version")),
        ("g++", ("g++", "--version")),
        ("rustc +1.88.0", ("rustc", "+1.88.0", "--version")),
        ("cargo +1.88.0", ("cargo", "+1.88.0", "--version")),
        ("ninja", ("ninja", "--version")),
        ("python3", ("python3", "--version")),
        ("bwrap", ("bwrap", "--version")),
        ("git", ("git", "--version")),
        ("bc", ("bc", "--version")),
    ]
    if meson_bin is not None:
        tools.insert(5, ("meson", (str(meson_bin), "--version")))
    for label, cmd in tools:
        lines.append(f"- `{label}`: `{_first_line(cmd)}`")

    if Path("/usr/bin/dpkg-query").is_file():
        lines.append("- Distro packages (`dpkg-query`):")
        for pkg in DISTRO_PKGS:
            ver = _first_line(("dpkg-query", "-W", "-f=${Package}=${Version}", pkg))
            lines.append(f"  - `{ver}`")
    elif Path("/usr/bin/pacman").is_file():
        lines.append("- Distro packages (`pacman`):")
        for pkg in ARCH_PKGS:
            ver = _first_line(("pacman", "-Q", pkg))
            lines.append(f"  - `{ver}`")
    return "\n".join(lines) + "\n"


def _read_verified_nonce(receipt_dir: Path, case: str) -> str:
    verified = receipt_dir / "verified.txt"
    lines = verified.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise ValueError(f"{case}: empty verified.txt")
    match = NONCE_LINE.fullmatch(lines[0])
    if match is None or match[2] != case:
        raise ValueError(f"{case}: unexpected verified.txt header: {lines[0]!r}")
    return match[1]


def run_subset(build_dir: Path, receipts_dir: Path, cases: tuple[str, ...] = CI_CASES,
               summary_out: Path | None = None) -> tuple[list[tuple[str, str, int, int, float]], str]:
    """Run every case in `cases` once sequentially, check distinct nonces, and format summary."""
    receipts_dir.mkdir(parents=True, exist_ok=True)
    results: list[tuple[str, str, int, int, float]] = []
    seen_nonces: set[str] = set()
    rows = [
        "| Case | Status | Events | Effects | Elapsed (s) | Nonce prefix |",
        "| --- | --- | ---: | ---: | ---: | --- |",
    ]
    failed: tuple[str, str] | None = None
    total_started = time.monotonic()

    for idx, case in enumerate(cases, 1):
        started = time.monotonic()
        case_dir = receipts_dir / case
        print(f"[{idx}/{len(cases)}] Running {case} (TCG)...", flush=True)
        try:
            receipt = run_discovery.run_discovery(build_dir, case_dir, case, development=False)
            nonce = _read_verified_nonce(case_dir, case)
            if nonce in seen_nonces:
                raise ValueError(f"duplicate receipt nonce for {case}: {nonce}")
            seen_nonces.add(nonce)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            elapsed = time.monotonic() - started
            failed = (case, f"{type(error).__name__}: {error}")
            rows.append(f"| `{case}` | FAIL | - | - | {elapsed:.1f} | - |")
            print(f"[{idx}/{len(cases)}] FAIL {case} in {elapsed:.1f}s: {error}", file=sys.stderr, flush=True)
            break
        elapsed = time.monotonic() - started
        results.append((case, nonce, len(receipt.events), len(receipt.effects), elapsed))
        rows.append(
            f"| `{case}` | PASS | {len(receipt.events)} | {len(receipt.effects)} | {elapsed:.1f} | `{nonce[:12]}` |"
        )
        print(
            f"[{idx}/{len(cases)}] PASS {case} ({len(receipt.events)} events, "
            f"{len(receipt.effects)} effects, {elapsed:.1f}s, nonce={nonce[:12]})",
            flush=True,
        )

    total_elapsed = time.monotonic() - total_started
    status_word = "PASS" if failed is None else f"FAIL ({failed[0]})"
    summary_lines = [
        "## Book 2 Lab CI Subset (QEMU TCG, single run per case)",
        "",
        f"- Result: **{status_word}** ({len(results)}/{len(cases)} cases, {len(seen_nonces)} distinct nonces, {total_elapsed:.1f}s)",
        "",
        *rows,
        "",
    ]
    if failed is not None:
        summary_lines.append(f"Failure detail (`{failed[0]}`): `{failed[1]}`")
        summary_lines.append("")
    summary_text = "\n".join(summary_lines)
    (receipts_dir / "summary.md").write_text(summary_text, encoding="utf-8")
    if summary_out is not None:
        with summary_out.open("a", encoding="utf-8") as stream:
            stream.write(summary_text)
    if failed is not None:
        raise ValueError(f"CI subset failed at {failed[0]}: {failed[1]}")
    return results, summary_text


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Rung 3 Book 2 lab CI helper.")
    sub = parser.add_subparsers(dest="command", required=True)

    env_cmd = sub.add_parser("env-report", help="Print accelerator and tool versions.")
    env_cmd.add_argument("--meson", type=Path, default=None, help="Path to pinned meson executable.")

    run_cmd = sub.add_parser("run-subset", help="Run the defined Rung 3 case subset once each.")
    run_cmd.add_argument("build_dir", type=Path)
    run_cmd.add_argument("receipts_dir", type=Path)
    run_cmd.add_argument("--summary-out", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "env-report":
        sys.stdout.write(collect_env_report(args.meson))
        return 0
    if args.command == "run-subset":
        try:
            build = run_guest.scratch_path(str(args.build_dir), exists=True)
            receipts = run_guest.scratch_path(str(args.receipts_dir), exists=False)
            run_subset(build, receipts, summary_out=args.summary_out)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"Book 2 lab CI subset failed: {error}", file=sys.stderr)
            return 1
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

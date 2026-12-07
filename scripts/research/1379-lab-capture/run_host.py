"""Host runner for the Book 2 lab capture crate.

python3 -B run_host.py [--allow-ci-trigger-deps] SCRATCH UAPI runs every gate in
order and stops at the first failure: a clean tree at one commit, the four
guards, an export of that commit, the UAPI witness against
fixtures/uapi-host.txt, the C++ reservation oracle against validity.txt, the
test build, and the crate's tests inside the Stage A sandbox. Passing
--allow-ci-trigger-deps (used only by .github/workflows/book2-lab.yml) also
admits that workflow's non-lab trigger dependencies in the scope guard while
keeping local proof runs strict. Every gate that compiles or runs crate code
reads the export, never the working tree. The test executable never runs on the
host. Everything the runner writes goes to a fresh run-host.* directory under
SCRATCH.
"""

import difflib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

# Before the imports below, so that a run without -B writes no __pycache__
# into this directory or 1379-stage-a.
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "1379-stage-a"))
from artifact_receipt import executable_receipt, verify_executable  # noqa: E402
from native.check_headers import check_headers  # noqa: E402
from run_isolated import BWRAP, PREFLIGHT, _scratch_path  # noqa: E402

from guards import (  # noqa: E402
    CARGO_CONFIGS,
    TOOL_ENV,
    GateFailure,
    cargo_env,
    cargo_home,
    changes_outside_allowlist,
    check_cargo_configs,
    git_env,
    no_environment_reads,
    no_lab_types_in_product,
    no_workspace_dependency,
    rustup_cargo,
)

PIN = "988117cc1bb17338c586a4e21ade88b5397eac33"
# The paths of the recorded commit the gates build from, relative to the
# repository root: the crate, the lab whose lab_contract.cpp the oracle
# links, and the Stage A header check that check_uapi.sh runs from beside it.
CRATE = "scripts/research/1379-lab-capture"
LAB_DIR = "scripts/research/1379-lab-discovery"
EXPORTED = (CRATE, LAB_DIR, "scripts/research/1379-stage-a/native/check_headers.py")
GOLDEN = "uapi-host.txt"
LAB_TEST = "irlume_book2_lab_capture"
GUARDS = (
    "changes_outside_allowlist", "no_workspace_dependency",
    "no_lab_types_in_product", "no_environment_reads",
)
# Workflow-trigger dependency paths admitted only under --allow-ci-trigger-deps
# in .github/workflows/book2-lab.yml; local proof runs keep guards.ALLOWED strict.
CI_TRIGGER_ALLOWED = ("scripts/research/1379-stage-a/",)
CI_TRIGGER_EXACT = frozenset({
    "scripts/ci-bubblewrap.sh",
    "scripts/ci/prefer-ubuntu-archive.py",
})
VERDICTS = ("valid", "invalid", "cpp-unknown")
RUNNING = re.compile(r"^running (\d+) tests?$", re.M)
RESULT = re.compile(
    r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; "
    r"0 filtered out; finished in [\d.]+s$",
    re.M,
)


class Summary:
    """The run's record: each line goes to stdout and to summary.txt."""

    def __init__(self, path: Path):
        self.path = path

    def add(self, line: str) -> None:
        print(line, flush=True)
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")


def _tail(text: str, lines: int = 20) -> str:
    return "\n".join((text or "").splitlines()[-lines:])


def repo_root() -> Path:
    out = subprocess.run(
        ("git", "-C", str(HERE), "rev-parse", "--show-toplevel"),
        check=True, capture_output=True, text=True, env=git_env(), timeout=30,
    ).stdout
    return Path(out.strip())


def resolve_base(repo: Path) -> str:
    """`git merge-base HEAD origin/main`, else `main`."""
    run = subprocess.run(
        ("git", "-C", str(repo), "merge-base", "HEAD", "origin/main"),
        capture_output=True, text=True, env=git_env(), timeout=30,
    )
    return run.stdout.strip() if run.returncode == 0 and run.stdout.strip() else "main"


def check_tree(repo: Path) -> str:
    """`HEAD`, once `git status --porcelain` shows the tree has no change.

    The runner calls it before its first gate and again after its last, and
    fails when `HEAD` differs between the two. The gates build an export of
    the commit recorded first ([export_tree]), never the working tree.
    """
    status = subprocess.run(
        ("git", "-C", str(repo), "status", "--porcelain", "--untracked-files=all"),
        check=True, capture_output=True, text=True, env=git_env(), timeout=60,
    ).stdout
    if status.strip():
        paths = [line[3:] for line in status.splitlines() if line]
        raise GateFailure("the tree has uncommitted changes: " + ", ".join(paths))
    return subprocess.run(
        ("git", "-C", str(repo), "rev-parse", "HEAD"),
        check=True, capture_output=True, text=True, env=git_env(), timeout=30,
    ).stdout.strip()


def export_tree(repo: Path, head: str, work: Path) -> Path:
    """work/export: `git archive` of `head` at the EXPORTED paths, unpacked.

    The export comes from the commit object, so no edit of the working tree,
    made or reverted at any time during the run, reaches a gate that reads it.
    """
    export = work / "export"
    export.mkdir()
    archive = work / "export.tar"
    subprocess.run(
        ("git", "-C", str(repo), "archive", "--format=tar", f"--output={archive}",
         head, "--", *EXPORTED),
        stdin=subprocess.DEVNULL, check=True, capture_output=True, text=True,
        env=git_env(), timeout=120,
    )
    subprocess.run(
        ("tar", "-x", "--no-same-owner", "-f", str(archive), "-C", str(export)),
        stdin=subprocess.DEVNULL, check=True, capture_output=True, text=True,
        env=TOOL_ENV, timeout=120,
    )
    archive.unlink()
    return export


def run_guards(repo: Path, base: str, *, allow_ci_trigger_deps: bool = False) -> None:
    if allow_ci_trigger_deps:
        scope_findings = changes_outside_allowlist(
            repo, base, extra_allowed=CI_TRIGGER_ALLOWED, extra_exact=CI_TRIGGER_EXACT,
        )
    else:
        scope_findings = changes_outside_allowlist(repo, base)
    findings = [
        *scope_findings,
        *no_workspace_dependency(repo),
        *no_lab_types_in_product(repo),
        *no_environment_reads(HERE),
    ]
    if findings:
        raise GateFailure("\n".join(findings))


def check_uapi_source(uapi: Path) -> None:
    """UAPI/source.txt names the pinned commit and a clean checkout."""
    lines = (uapi / "source.txt").read_text(encoding="utf-8").splitlines()
    if f"source: {PIN}" not in lines or "dirty_lines: 0" not in lines:
        raise GateFailure(f"{uapi}/source.txt does not name a clean checkout of {PIN}")


def check_witness(uapi: Path, work: Path, *, script: Path, golden: Path) -> None:
    """check_uapi.sh into an empty work/uapi, then its output against golden."""
    out = work / "uapi"
    out.mkdir()
    log = work / "check_uapi.log"
    with log.open("w", encoding="utf-8") as stream:
        run = subprocess.run(
            ("bash", str(script), str(uapi), str(out)),
            stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
            env=TOOL_ENV, cwd=work, timeout=300,
        )
    if run.returncode != 0:
        raise GateFailure(f"check_uapi.sh exited {run.returncode}:\n"
                          + _tail(log.read_text(encoding="utf-8")))
    derived = out / "uapi.txt"
    if not derived.is_file():
        raise GateFailure("check_uapi.sh wrote no uapi.txt")
    got, want = derived.read_bytes(), golden.read_bytes()
    if got != want:
        diff = difflib.unified_diff(
            want.decode(errors="replace").splitlines(keepends=True),
            got.decode(errors="replace").splitlines(keepends=True),
            str(golden), str(derived), n=0,
        )
        raise GateFailure(f"{derived} differs from {golden}:\n" + "".join(diff)[-2000:])


def build_oracle(uapi: Path, work: Path, crate: Path, lab: Path) -> Path:
    """The C++ oracle from crate and lab, every kernel header from UAPI, its
    trace checked."""
    out = work / "oracle"
    out.mkdir()
    binary = out / "reservation_oracle"
    trace = out / "oracle-headers.log"
    with trace.open("w", encoding="utf-8") as stream:
        run = subprocess.run(
            ("g++", "-std=c++20", "-O2", "-H", "-isystem", str(uapi / "include"),
             "-I", str(lab), str(crate / "native" / "reservation_oracle.cpp"),
             str(lab / "lab_contract.cpp"), "-o", str(binary)),
            stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
            env=TOOL_ENV, cwd=work, timeout=300,
        )
    text = trace.read_text(encoding="utf-8")
    if run.returncode != 0:
        raise GateFailure(f"oracle build exited {run.returncode}:\n" + _tail(text))
    check_headers("uapi", uapi / "include", text)
    return binary


def check_oracle(oracle: Path, fixtures: Path) -> tuple[int, int]:
    """Each fixture's oracle verdict against validity.txt, except cpp-unknown.

    Returns the number of fixtures compared and of cpp-unknown fixtures.
    """
    entries = []
    for line in (fixtures / "validity.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            continue
        parts = line.split(" ")
        if len(parts) != 2 or not parts[0] or parts[1] not in VERDICTS:
            raise GateFailure(f"malformed validity.txt line: {line!r}")
        entries.append((parts[0], parts[1]))
    names = [name for name, _ in entries]
    files = sorted(p.name for p in fixtures.iterdir() if p.name != "validity.txt")
    if names != sorted(set(names)):
        raise GateFailure("validity.txt is not sorted by name, or repeats a fixture")
    if names != files:
        raise GateFailure(f"validity.txt names {names}, the fixtures are {files}")
    compared = unknown = 0
    for name, verdict in entries:
        with (fixtures / name).open("rb") as stdin:
            run = subprocess.run(
                (str(oracle),), stdin=stdin, capture_output=True, text=True,
                env=TOOL_ENV, timeout=30,
            )
        if run.returncode != 0 or run.stdout not in ("valid\n", "invalid\n"):
            raise GateFailure(f"oracle on {name}: exit {run.returncode}, "
                              f"output {run.stdout!r}, {_tail(run.stderr, 4)}")
        if verdict == "cpp-unknown":
            unknown += 1
        elif run.stdout != verdict + "\n":
            raise GateFailure(f"oracle says {run.stdout.strip()} for {name}, "
                              f"validity.txt says {verdict}")
        else:
            compared += 1
    if compared == 0:
        raise GateFailure("validity.txt has no fixture the oracle can judge")
    return compared, unknown


def build_tests(work: Path, crate: Path) -> Path:
    """The one test executable of the crate at `crate`, built into work, with
    its receipt. Cargo runs in `crate`, so no Cargo configuration of the
    working tree applies, and [check_cargo_configs] first refuses one in
    `crate`, any of its ancestors or the Cargo home. Cargo is rustup's proxy
    in the Cargo home's `bin` ([rustup_cargo]), which handles `+1.88.0`, run
    with [cargo_env] as its whole environment, as guard 2 runs it."""
    home = cargo_home()
    check_cargo_configs(crate, home)
    cargo = rustup_cargo(home)
    target = work / "rust-target"
    target.mkdir()
    log = work / "cargo-test-build.log"
    with log.open("w", encoding="utf-8") as stream:
        build = subprocess.run(
            (str(cargo), "+1.88.0", "test", "--locked", "--offline", "--no-run",
             "--message-format=json", "--manifest-path", str(crate / "Cargo.toml")),
            env=cargo_env(target), cwd=crate,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stream,
            text=True, timeout=1800,
        )
    if build.returncode != 0:
        raise GateFailure(f"cargo test --no-run exited {build.returncode}:\n"
                          + _tail(log.read_text(encoding="utf-8")))
    # Every test executable cargo built, of any target: the crate must have one.
    tests = [
        item for item in map(json.loads, build.stdout.splitlines())
        if item.get("reason") == "compiler-artifact" and item["profile"]["test"]
        and item["executable"]
    ]
    if not tests:
        raise GateFailure("expected one test executable, cargo built none")
    if len(tests) > 1:
        found = ", ".join(f"{t['target']['name']} ({'/'.join(t['target']['kind'])})"
                          for t in tests)
        raise GateFailure(f"expected one test executable, cargo built {len(tests)}: {found}")
    test, = tests
    name, kind = test["target"]["name"], test["target"]["kind"]
    if name != LAB_TEST or kind != ["lib"]:
        raise GateFailure(f"expected the test executable of library {LAB_TEST}, "
                          f"cargo built {name} ({'/'.join(kind)})")
    path = _scratch_path(test["executable"])
    if not path.is_relative_to(target):
        raise GateFailure("test executable is outside the chosen Cargo target directory")
    path.with_name(path.name + ".sha256").write_text(executable_receipt(path), encoding="utf-8")
    return path


LOADER_TARGETS = (Path("/usr/lib"), Path("/usr/lib64"))


def sandbox_run(argv, *, mounts=(), env=(), timeout=15) -> subprocess.CompletedProcess:
    """Run `argv` in a user/network-isolated bubblewrap sandbox matching Stage A."""
    args = [
        BWRAP, "--unshare-all", "--new-session", "--die-with-parent", "--clearenv",
        "--cap-drop", "ALL",
        "--ro-bind", "/usr", "/usr",
    ]
    for path in ("/lib", "/lib64"):
        target = Path(path).resolve(strict=True)
        if target not in LOADER_TARGETS:
            raise ValueError(f"unexpected loader path {path} -> {target}")
        args.extend(("--symlink", target.relative_to("/").as_posix(), path))
    args.extend((
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
        "--dir", "/etc", "--dir", "/run", "--dir", "/home", "--dir", "/sys",
        "--dir", "/sdk", "--dir", "/sdk/lib",
        "--dir", "/tmp/fixture-home", "--chdir", "/tmp",
        "--setenv", "HOME", "/tmp/fixture-home", "--setenv", "PATH", "/usr/bin",
        "--setenv", "LC_ALL", "C",
    ))
    for source, dest in mounts:
        args.extend(("--ro-bind", str(source), dest))
    for name, value in env:
        args.extend(("--setenv", name, value))
    args.extend(("--", *argv))
    return subprocess.run(
        args, check=True, text=True, capture_output=True, stdin=subprocess.DEVNULL,
        close_fds=True, timeout=timeout, env=TOOL_ENV,
    )


def check_isolation() -> list[str]:
    """PREFLIGHT in the sandbox, in user and network namespaces of its own."""
    outer = [os.readlink("/proc/self/ns/user"), os.readlink("/proc/self/ns/net")]
    inner = sandbox_run(("/usr/bin/python3", "-I", "-c", PREFLIGHT)).stdout.splitlines()
    if (len(inner) != 2 or not inner[0].startswith("user:[") or not inner[1].startswith("net:[")
            or any(a == b for a, b in zip(inner, outer, strict=True))):
        raise GateFailure("user and network namespace isolation not confirmed")
    return inner


def count_tests(output: str) -> int:
    """N from one `running N tests` and one full, clean `test result:` line."""
    start, end = RUNNING.findall(output), RESULT.findall(output)
    results = re.findall(r"^test result:", output, re.M)
    if len(start) != 1 or len(results) != 1 or start != end or int(start[0]) == 0:
        raise ValueError("expected one nonzero test run with no failure, ignore or filter")
    count = int(start[0])
    names = re.findall(r"^test (\S+) (?:- should panic )?\.\.\. ok$", output, re.M)
    if len(names) != count or len(set(names)) != count:
        raise ValueError(f"expected {count} passing test lines, found {len(names)}")
    return count


def run_sandboxed(test_bin: Path, work: Path) -> int:
    """The test executable inside the sandbox, never on the host."""
    verify_executable(test_bin)
    out, err = work / "lab-test.out", work / "lab-test.err"
    try:
        run = sandbox_run(("/lab-test",), mounts=((test_bin, "/lab-test"),), timeout=600)
    except subprocess.CalledProcessError as error:
        out.write_text(error.stdout or "", encoding="utf-8")
        err.write_text(error.stderr or "", encoding="utf-8")
        raise GateFailure(f"sandboxed tests exited {error.returncode}:\n"
                          + _tail(error.stdout) + "\n" + _tail(error.stderr)) from error
    out.write_text(run.stdout, encoding="utf-8")
    err.write_text(run.stderr, encoding="utf-8")
    return count_tests(run.stdout)


def _gate(name: str, step, *args):
    try:
        return step(*args)
    except GateFailure as error:
        raise GateFailure(f"{name}: {error}") from error
    except subprocess.CalledProcessError as error:
        detail = _tail(error.stderr if isinstance(error.stderr, str) else "")
        raise GateFailure(f"{name}: {error}\n{detail}".rstrip()) from error
    except Exception as error:  # any surprise fails the gate, by name
        raise GateFailure(f"{name}: {type(error).__name__}: {error}") from error


def run_gates(scratch: Path, uapi: Path, *, allow_ci_trigger_deps: bool = False) -> int:
    work = Path(tempfile.mkdtemp(prefix="run-host.", dir=scratch))
    summary = Summary(work / "summary.txt")
    summary.add(f"work {work}")
    repo = _gate("commit", repo_root)
    head = _gate("commit", check_tree, repo)
    summary.add(f"commit {head} with a clean tree")
    base = _gate("guards", resolve_base, repo)
    if allow_ci_trigger_deps:
        _gate("guards", lambda: run_guards(repo, base, allow_ci_trigger_deps=True))
        summary.add(f"guards 4 passed against base {base} (ci-trigger-deps)")
    else:
        _gate("guards", run_guards, repo, base)
        summary.add(f"guards 4 passed against base {base}")
    export = _gate("export", export_tree, repo, head, work)
    crate, lab = export / CRATE, export / LAB_DIR / "lab"
    summary.add(f"export {export} holds commit {head} ({', '.join(EXPORTED)});"
                " every later gate builds from it, not from the working tree")
    _gate("uapi-witness", check_uapi_source, uapi)
    _gate("uapi-witness", lambda: check_witness(
        uapi, work, script=crate / "native" / "check_uapi.sh",
        golden=crate / "fixtures" / GOLDEN))
    summary.add(f"uapi-witness {work / 'uapi' / 'uapi.txt'} equals {GOLDEN}"
                f" (trace {work / 'uapi' / 'uapi-headers.log'})")
    oracle = _gate("oracle", build_oracle, uapi, work, crate, lab)
    compared, unknown = _gate("oracle", check_oracle, oracle,
                              crate / "fixtures" / "reservation")
    summary.add(f"oracle {compared} fixtures agree with validity.txt, {unknown} cpp-unknown"
                f" (trace {work / 'oracle' / 'oracle-headers.log'})")
    test_bin = _gate("test-build", build_tests, work, crate)
    summary.add(f"test-executable {executable_receipt(test_bin)}".rstrip())
    inner = _gate("isolation", check_isolation)
    summary.add(f"isolation {' '.join(inner)}")
    count = _gate("sandboxed-tests", run_sandboxed, test_bin, work)
    summary.add(f"lab-tests {count} passed in the sandbox")
    end = _gate("tree-end", check_tree, repo)
    if end != head:
        raise GateFailure(f"tree-end: HEAD moved from {head} to {end}")
    summary.add(f"tree-end commit {head} with a clean tree, checked again after the last gate")
    return count


def main(argv: list[str]) -> int:
    allow_ci_trigger_deps = False
    args = list(argv)
    if args and args[0] == "--allow-ci-trigger-deps":
        allow_ci_trigger_deps = True
        args = args[1:]
    if len(args) != 2 or any(arg.startswith("-") for arg in args):
        print("usage: run_host.py [--allow-ci-trigger-deps] SCRATCH UAPI", file=sys.stderr)
        return 2
    try:
        if os.geteuid() == 0:
            raise GateFailure("arguments: refusing to run as root")
        scratch, uapi = (_gate("arguments", _scratch_path, value) for value in args)
        count = run_gates(scratch, uapi, allow_ci_trigger_deps=allow_ci_trigger_deps)
    except GateFailure as error:
        print(f"Host run refused at {error}", file=sys.stderr)
        return 1
    print(f"Host run passed: every runner gate, {count} tests in the sandbox.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""B11 guards: the lab capture crate stays outside the product.

Each guard returns its findings as strings; an empty list passes. A guard
that cannot run (a missing base ref, a failing cargo) raises instead.
"""

import json
import os
from pathlib import Path
import re
import subprocess

LAB = "scripts/research/1379-lab-capture/"
ALLOWED = (LAB, "docs/superpowers/")
LAB_PACKAGE = "irlume-book2-lab-capture"
# The crate name, the shared prefix of its test case directories, the
# package name and the directory name: a product file naming any of them
# reaches the lab crate.
LAB_NAMES = (
    "irlume_book2_lab_capture", "book2_lab_", "irlume-book2-lab-capture", "1379-lab-capture",
)
PRODUCT = ("crates/", "fuzz/", "kcm/", "nix/", "packaging/")

TEST_ATTR = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
INNER_ATTR = re.compile(r"\s*#\s*!\s*\[([^\]]*)\]")
ENV_READS = re.compile(
    r"\benv\s*::"
    r"|\buse\s+std\s*::\s*env\b"
    r"|\b(?:option_)?env\s*!"
    r"|\b(?:secure_)?getenv\b"
    r"|\benviron\b"
)
# A `use` item, up to its semicolon, and the two ways it can bind `env`
# under another name: `env as e` (alone or in a group) and `env::{self as e}`.
USE_ITEM = re.compile(r"\buse\b[^;]*;")
ENV_AS = re.compile(r"\benv\s+as\s+([A-Za-z_][A-Za-z0-9_]*)")
ENV_GROUP = re.compile(r"\benv\s*::\s*\{")
SELF_AS = re.compile(r"\bself\s+as\s+([A-Za-z_][A-Za-z0-9_]*)")
MOD_HEAD = re.compile(
    r"(?:\s*#\s*\[[^\]]*\])*\s*(?:pub\s*(?:\([^)]*\))?\s*)?"
    r"mod\s+[A-Za-z_][A-Za-z0-9_]*\s*([{;])"
)
# A raw string, byte string or C string: r"", br"", cr"", with any #s.
RAW_STR = re.compile(r'[bc]?r(#*)"')
CHAR_LIT = re.compile(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^\\'])'")


def git_env() -> dict[str, str]:
    """The whole environment of every git call of the guards and of the
    host runner: `PATH=/usr/bin`, `LC_ALL=C`, and the caller's HOME when
    set, where git reads its global configuration (a `safe.directory`
    entry among it). No GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or
    GIT_OBJECT_DIRECTORY of the caller's reaches git, so every call reads
    the repository it names with `-C`."""
    env = {"PATH": "/usr/bin", "LC_ALL": "C"}
    if os.environ.get("HOME"):
        env["HOME"] = os.environ["HOME"]
    return env


def _git(repo, *args):
    return subprocess.run(
        ("git", "-C", str(repo), *args),
        check=True, capture_output=True, text=True, env=git_env(),
    ).stdout


def changes_outside_allowlist(repo: Path, base: str) -> list[str]:
    """Every path outside the lab crate and the plans that differs from `base`.

    The union of four lists: the working tree against `base` (staged and
    unstaged changes), the index against `base` (staged changes, even when
    the working tree puts them back), `HEAD` against `base` (committed
    changes, even when the working tree puts them back), and untracked
    files that are not ignored, which a build would see as much as a
    tracked one.
    """
    _git(repo, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    paths = set()
    for args in (
        ("diff", "--name-only", "--no-renames", "-z", base, "--"),
        ("diff", "--cached", "--name-only", "--no-renames", "-z", base, "--"),
        ("diff", "--name-only", "--no-renames", "-z", base, "HEAD", "--"),
        ("ls-files", "-z", "--others", "--exclude-standard"),
    ):
        paths.update(_git(repo, *args).split("\0"))
    return [
        f"changed outside the allowlist: {path}"
        for path in sorted(paths)
        if path and not path.startswith(ALLOWED)
    ]


def no_workspace_dependency(repo: Path) -> list[str]:
    """Root workspace packages that are, or depend on, the lab crate.

    The lab crate is its own workspace root inside the root workspace's
    directory, so a path dependency on it makes cargo refuse with "multiple
    workspace roots". That refusal, naming the lab directory, is the finding;
    any other cargo failure raises.
    """
    lab = (Path(repo) / LAB).resolve()
    # shortcut: this call inherits the caller's environment, unlike the
    # runner's test build. `PATH` picks the proxy, and `RUSTUP_HOME` or
    # `HOME` the toolchain; the test build takes its toolchain from the
    # caller's `RUSTUP_HOME` and `HOME` too, on purpose, but runs the proxy
    # from the Cargo home by absolute path with `PATH=/usr/bin`. With
    # `--no-deps` and `--offline` the call lists the root workspace's
    # packages from their manifests and resolves nothing, which leaves the
    # build's variables (`CARGO_*`, `RUSTFLAGS`, `RUSTC*`) nothing to
    # shape. Give it the runner's `cargo_env` when this guard ever resolves
    # dependencies.
    run = subprocess.run(
        ("cargo", "+1.88.0", "metadata", "--format-version", "1", "--no-deps",
         "--offline", "--manifest-path", "Cargo.toml"),
        cwd=repo, capture_output=True, text=True,
    )
    if run.returncode != 0:
        if "multiple workspace roots" in run.stderr and str(lab) in run.stderr:
            return [f"root workspace reaches {LAB_PACKAGE} by path: {run.stderr.strip()}"]
        raise subprocess.CalledProcessError(run.returncode, run.args, run.stdout, run.stderr)
    meta = json.loads(run.stdout)

    def in_lab(path):
        return path is not None and Path(path).resolve().is_relative_to(lab)

    findings = []
    for package in meta["packages"]:
        if package["name"] == LAB_PACKAGE or in_lab(package["manifest_path"]):
            findings.append(f"workspace member is the lab crate: {package['manifest_path']}")
        for dep in package["dependencies"]:
            if dep["name"] == LAB_PACKAGE or in_lab(dep.get("path")):
                findings.append(f"{package['name']} depends on {dep['name']}")
    return findings


def no_lab_types_in_product(repo: Path) -> list[str]:
    """Product files, tracked or untracked, that name the lab crate."""
    out = _git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    findings = []
    for name in sorted(set(out.split("\0"))):
        path = Path(repo) / name
        if not name.startswith(PRODUCT) or not path.is_file():
            continue
        text = path.read_bytes().decode("utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            if any(word in line for word in LAB_NAMES):
                findings.append(f"{name}:{number}: names the lab crate")
    return findings


def _ident_before(text, i):
    return i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")


def _code_only(text):
    """Blank comments and literal contents, keeping offsets and newlines."""
    out = list(text)
    i, n = 0, len(text)

    def blank(start, end):
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif (raw := RAW_STR.match(text, i)) and not _ident_before(text, i):
            close = '"' + raw.group(1)
            end = text.find(close, raw.end())
            end = n if end < 0 else end + len(close)
            blank(raw.end(), end - len(close))
            i = end
        elif text[i] == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(i + 1, min(j, n))
            i = j + 1
        elif char := CHAR_LIT.match(text, i):
            blank(char.start() + 1, char.end() - 1)
            i = char.end()
        else:
            i += 1
    return "".join(out)


def _test_module_end(code, start):
    """End offset of the `mod` that the attribute ending at `start` decorates.

    Returns None when the attribute decorates anything else (a field, a
    variant, a function), so that code stays scanned.
    """
    head = MOD_HEAD.match(code, start)
    if not head:
        return None
    if head.group(1) == ";":
        return head.end()
    depth = 0
    for k in range(head.end() - 1, len(code)):
        if code[k] == "{":
            depth += 1
        elif code[k] == "}":
            depth -= 1
            if depth == 0:
                return k + 1
    return None


def _test_only(code):
    pos = 0
    while attr := INNER_ATTR.match(code, pos):
        if TEST_ATTR.fullmatch("#[" + attr.group(1) + "]"):
            return True
        pos = attr.end()
    return False


def _env_aliases(code, scanned):
    """The names a `use` item in scanned code binds `env` to, except `_`."""
    names = set()
    for item in USE_ITEM.finditer(code):
        if not scanned(item.start()):
            continue
        text = item.group(0)
        names.update(m.group(1) for m in ENV_AS.finditer(text))
        for group in ENV_GROUP.finditer(text):
            # Keep only the text directly inside `env::{...}`: a `self`
            # nested deeper names a module below env, not env.
            top, depth = [], 1
            for ch in text[group.end():]:
                depth += (ch == "{") - (ch == "}")
                if depth == 0:
                    break
                top.append(ch if depth == 1 and ch not in "{}" else " ")
            names.update(m.group(1) for m in SELF_AS.finditer("".join(top)))
    names.discard("_")
    return names


def no_environment_reads(crate: Path) -> list[str]:
    """Environment reads in `src/**/*.rs` outside `#[cfg(test)]` modules.

    A read is an `env` path or macro, `getenv` or `environ`, or a path
    through a name a non-test `use` item binds `env` to (`use std::env as
    e;`, `use std::{env::{self as e}};`) in the same file.
    """
    findings = []
    for path in sorted((Path(crate) / "src").rglob("*.rs")):
        code = _code_only(path.read_text(encoding="utf-8"))
        if _test_only(code):
            continue
        spans = []
        for attr in TEST_ATTR.finditer(code):
            if spans and attr.start() < spans[-1][1]:
                continue
            end = _test_module_end(code, attr.end())
            if end is not None:
                spans.append((attr.start(), end))

        def scanned(offset):
            return not any(a <= offset < b for a, b in spans)

        rel = path.relative_to(crate)
        for read in ENV_READS.finditer(code):
            if not scanned(read.start()):
                continue
            line = code.count("\n", 0, read.start()) + 1
            findings.append(f"{rel}:{line}: reads the environment: {read.group(0)}")
        for alias in sorted(_env_aliases(code, scanned)):
            for read in re.finditer(rf"\b{re.escape(alias)}\s*::", code):
                if not scanned(read.start()):
                    continue
                line = code.count("\n", 0, read.start()) + 1
                findings.append(
                    f"{rel}:{line}: reads the environment through alias {alias}: "
                    f"{read.group(0)}"
                )
    return findings

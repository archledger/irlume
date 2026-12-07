"""B11 guards: the lab capture crate stays outside the product.

Each guard returns its findings as strings; an empty list passes. A guard
that cannot run (a missing base ref, no Cargo home or no cargo in it, a
failing cargo) raises instead.

Every git call runs with [git_env] and every Cargo call with [cargo_env],
Cargo being rustup's proxy in the Cargo home's `bin` ([rustup_cargo]): the
host runner imports these, so its gates and the guards share one definition
of each.
"""

import json
import os
from pathlib import Path
import re
import subprocess

LAB = "scripts/research/1379-lab-capture/"
ALLOWED = (
    LAB,
    "scripts/research/1379-lab-discovery/",
    "scripts/research/1379-lab-boot/",
    "docs/superpowers/",
)
ALLOWED_EXACT = frozenset({".github/workflows/book2-lab.yml"})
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


class GateFailure(Exception):
    """A gate that did not pass; the message says which and why."""


# The names Cargo reads under each `.cargo` directory it searches.
CARGO_CONFIGS = ("config.toml", "config")
# Compilers and the oracle see no ambient include path, flag or locale.
TOOL_ENV = {"PATH": "/usr/bin", "LC_ALL": "C"}


def cargo_home() -> Path:
    """The Cargo home the test build and guard 2 use: `$CARGO_HOME` when
    set and not empty, else `$HOME/.cargo`, as an absolute path.

    Cargo reads its registry cache, the one dependency `libc` among it, and
    a configuration file from there. Refuses when neither names a directory.
    """
    value = os.environ.get("CARGO_HOME")
    if value:
        home = Path(os.path.abspath(value))
    elif os.environ.get("HOME"):
        home = Path(os.path.abspath(os.environ["HOME"])) / ".cargo"
    else:
        home = None
    if home is None:
        raise GateFailure("neither CARGO_HOME nor HOME is set, so the run names no Cargo home;"
                          " the test build cannot read the registry cache without one")
    if not home.is_dir():
        raise GateFailure(f"{'CARGO_HOME' if value else 'HOME'} names no Cargo home ({home} is"
                          " not a directory); the test build cannot read the registry cache"
                          " without one")
    return home


def check_cargo_configs(crate: Path, home: Path) -> None:
    """Refuses when Cargo, run in `crate` with its home at `home`, would
    read a configuration file.

    Cargo reads `.cargo/config.toml` and `.cargo/config` from its working
    directory and every ancestor up to `/`, and `config.toml` and `config`
    in its home, so a file in the scratch directory or above it, or in the
    Cargo home, would shape the test build without being in the commit. The
    search starts at `crate`, so one inside the export refuses too. Anything
    at any of these paths, file or not, refuses, named.
    """
    paths = [directory / ".cargo" / name
             for directory in (crate, *crate.parents) for name in CARGO_CONFIGS]
    paths += [home / name for name in CARGO_CONFIGS]
    for path in paths:
        if os.path.lexists(path):
            raise GateFailure(f"Cargo would read {path} into the test build; "
                              "remove it before the run")


def cargo_env(target: Path | None = None) -> dict[str, str]:
    """The whole environment of every Cargo call of the guards and of the
    host runner: nothing else of the runner's own reaches Cargo, so no
    `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `RUSTC_WRAPPER` or other `CARGO_*`
    variable shapes what is built or listed. `CARGO_TARGET_DIR` is `target`
    when given (the test build) and absent otherwise (guard 2, which builds
    nothing)."""
    env = {
        # /usr/bin only, as for the other gates: the linker `cc` and the
        # tools rustup's toolchain runs. Cargo itself runs by absolute path.
        "PATH": TOOL_ENV["PATH"],
        # Compiler messages without the caller's locale.
        "LC_ALL": TOOL_ENV["LC_ALL"],
    }
    if target is not None:
        # Where the build writes, under the run's directory.
        env["CARGO_TARGET_DIR"] = str(target)
    # HOME locates ~/.rustup (the 1.88.0 toolchain) and ~/.cargo (the
    # registry cache with `libc`); without it rustup and Cargo fall back to
    # the passwd entry, which could be another home than the one
    # [check_cargo_configs] examined. CARGO_HOME and RUSTUP_HOME pass only
    # when the caller set them, for homes placed elsewhere.
    for name in ("HOME", "CARGO_HOME", "RUSTUP_HOME"):
        if os.environ.get(name):
            env[name] = os.path.abspath(os.environ[name])
    return env


def rustup_cargo(home: Path) -> Path:
    """`home/bin/cargo`, rustup's proxy, which handles `+1.88.0`: the one
    Cargo every Cargo call of the guards and of the host runner runs, by
    absolute path. Refuses when it is not an executable file, so a `cargo`
    on the caller's PATH is never taken instead."""
    cargo = home / "bin" / "cargo"
    if not (cargo.is_file() and os.access(cargo, os.X_OK)):
        raise GateFailure(f"{cargo} is not an executable; the test build and guard 2 run"
                          " rustup's cargo from the Cargo home")
    return cargo


def _git(repo, *args):
    return subprocess.run(
        ("git", "-C", str(repo), *args),
        check=True, capture_output=True, text=True, env=git_env(),
    ).stdout


def changes_outside_allowlist(
    repo: Path,
    base: str,
    *,
    extra_allowed: tuple[str, ...] = (),
    extra_exact: frozenset[str] = frozenset(),
) -> list[str]:
    """Every path outside the lab directories, plans, and book2-lab workflow that differs from `base`.

    The union of four lists: the working tree against `base` (staged and
    unstaged changes), the index against `base` (staged changes, even when
    the working tree puts them back), `HEAD` against `base` (committed
    changes, even when the working tree puts them back), and untracked
    files that are not ignored, which a build would see as much as a
    tracked one.
    """
    for prefix in extra_allowed:
        if not prefix or not prefix.endswith("/"):
            raise ValueError(f"extra_allowed prefix must end with '/': {prefix!r}")
    allowed = ALLOWED + tuple(extra_allowed)
    allowed_exact = ALLOWED_EXACT | frozenset(extra_exact)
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
        if path and not path.startswith(allowed) and path not in allowed_exact
    ]


def no_workspace_dependency(repo: Path) -> list[str]:
    """Root workspace packages that are, or depend on, the lab crate.

    The lab crate is its own workspace root inside the root workspace's
    directory, so a path dependency on it makes cargo refuse with "multiple
    workspace roots". That refusal, naming the lab directory, is the finding;
    any other cargo failure raises.

    Cargo is the test build's: [rustup_cargo] of [cargo_home], run with
    [cargo_env] as its whole environment. No Cargo home, or no executable
    cargo in it, raises [GateFailure] as the test build does.
    """
    lab = (Path(repo) / LAB).resolve()
    cargo = rustup_cargo(cargo_home())
    # No check_cargo_configs here: this runs in the working tree, where the
    # repository's committed `.cargo/config.toml` applies to every Cargo
    # command a developer runs, and with `--no-deps` nothing a configuration
    # says changes the listing.
    run = subprocess.run(
        (str(cargo), "+1.88.0", "metadata", "--format-version", "1", "--no-deps",
         "--offline", "--manifest-path", "Cargo.toml"),
        cwd=repo, capture_output=True, text=True, env=cargo_env(),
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
    """Environment reads in `src/**/*.rs` and `examples/**/*.rs` outside
    `#[cfg(test)]` modules: an example is the guest's launcher and runs like
    library code.

    A read is an `env` path or macro, `getenv` or `environ`, or a path
    through a name a non-test `use` item binds `env` to (`use std::env as
    e;`, `use std::{env::{self as e}};`) in the same file.
    """
    findings = []
    sources = [*(Path(crate) / "src").rglob("*.rs"), *(Path(crate) / "examples").rglob("*.rs")]
    for path in sorted(sources):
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

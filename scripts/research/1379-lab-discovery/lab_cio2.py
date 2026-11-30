"""Produce the lab CIO2 driver from the pinned ipu3-cio2 source and two patches, and check the patches.

materialize PINNED OUT    copy the pinned ipu3-cio2.c and .h into OUT, apply cio2-port.patch, then
                          cio2-instrumentation.patch, and require every hook in its function
check                     the checks that need only the two patch files
check-pristine PINNED WORK  require the instrumentation patch to apply to the pristine files in WORK

PINNED is only read. Nothing edits a materialized file by hand.
"""

from dataclasses import dataclass, field
import argparse
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SIM = HERE / "kernel" / "book2-lab-sim"
PORT_PATCH = SIM / "cio2-port.patch"
INSTRUMENTATION_PATCH = SIM / "cio2-instrumentation.patch"
DRIVER_DIR = "drivers/media/pci/intel/ipu3"
FILES = ("ipu3-cio2.c", "ipu3-cio2.h")

# Functions (and the device struct) in which the port may change anything. The driver tail
# (boundary item 6) is free too: git names its hunk after the PM table that precedes it, which the
# port leaves as it is.
PORT_FREE = frozenset((
    "cio2_probe", "cio2_pci_probe", "cio2_remove", "cio2_pci_remove", "cio2_runtime_suspend",
    "cio2_runtime_resume", "cio2_suspend", "cio2_resume", "cio2_device", "cio2_pm_ops"))
PORT_SUBSTITUTIONS = (("&cio2->pci_dev->dev", "cio2->dev"), ("cio2->pci_dev->irq", "cio2->irq"))
# The run the port adds right after the last #include of ipu3-cio2.c, line for line.
PORT_INCLUDE_BLOCK = (
    '#include "book2_lab_hw.h"',
    "",
    "/* lab: simulated MMIO; see book2_lab_hw.h */",
    "#undef readl",
    "#define readl(addr) book2_lab_cio2_readl(addr)",
    "#undef writel",
    "#define writel(value, addr) book2_lab_cio2_writel((value), (addr))",
    "/* lab: instances are never freed, so no lock is ever destroyed and a",
    " * descriptor that outlives the registration can still lock it. */",
    "#define mutex_destroy(lock) do { } while (0)",
)
# Where the pinned files may change freely when the port check has them: these definitions of
# ipu3-cio2.c from the line that names each to its closing brace, the driver tail from the line
# that begins cio2_pci_id_table through the module_pci_driver line, and struct cio2_device of
# ipu3-cio2.h. Each must be in the pinned file exactly once.
PINNED_FREE_FUNCTIONS = ("cio2_pci_probe", "cio2_pci_remove", "cio2_runtime_suspend", "cio2_runtime_resume",
                         "cio2_suspend", "cio2_resume")
PINNED_TAIL = ("cio2_pci_id_table", "module_pci_driver(cio2_pci_driver);")
PINNED_FREE_STRUCT = "cio2_device"
# Every character other than "\n" at which str.splitlines() ends a line; patch ends lines at "\n" only.
LINE_BREAKS = "\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
LAB_COMMENT = re.compile(r"\s*/\* lab:(?:(?!\*/).)*\*/$")
COMMENT_LINE = re.compile(r"\s*/\*(?:(?!\*/).)*\*/\s*")

# The instrumentation's wrappers and the one pinned call each may make (None: there is no pinned
# subdevice open or close, the core's own runs regardless). Each also calls its log function and
# nothing else, except video_devdata() to find the node a file names.
WRAPPERS = {
    "cio2_subdev_open": (None, "book2_lab_node_opened"),
    "cio2_subdev_close": (None, "book2_lab_node_closed"),
    "cio2_v4l2_open": ("v4l2_fh_open", "book2_lab_node_opened"),
    "cio2_v4l2_release": ("vb2_fop_release", "book2_lab_node_closed"),
}
WRAPPER_ACCESSORS = frozenset(("video_devdata",))
# Names that differ between the pristine and the ported driver; no instrumentation line uses them.
PORT_ONLY = re.compile(r"pci_dev|\bpdev\b|cio2->dev\b|cio2->irq\b")

# Where each log hook must sit in the materialized ipu3-cio2.c: (function, a fragment of its line).
# Later stages extend this table with the stop-stage hooks.
HOOKS = (
    ("cio2_subdev_set_fmt", 'book2_lab_dev_record(sd->dev, sd->name, "fmt"'),
    ("cio2_v4l2_s_fmt", 'book2_lab_dev_record(q->vdev.dev.parent, q->vdev.name, "fmt"'),
    ("cio2_probe", "cio2->media_dev.ops = &book2_lab_media_ops"),
    ("cio2_queue_init", "book2_lab_node_new(q->subdev.dev, q->subdev.name"),
    ("cio2_queue_init", "book2_lab_node_new(vdev->dev.parent, vdev->name"),
    ("cio2_subdev_open", "book2_lab_node_opened(sd->dev, sd->name"),
    ("cio2_subdev_close", "book2_lab_node_closed(sd->dev, sd->name"),
    ("cio2_v4l2_open", "book2_lab_node_opened(vdev->dev.parent, vdev->name"),
    ("cio2_v4l2_release", "book2_lab_node_closed(vdev->dev.parent, vdev->name"),
)
LOG_CALL = re.compile(r"\bbook2_lab_(?!cio2_)\w+")


class LabError(Exception):
    pass


@dataclass
class Hunk:
    header: str
    old_start: int
    new_start: int
    lines: list = field(default_factory=list)  # (tag, text), tag in " -+"


@dataclass
class FileDiff:
    path: str
    hunks: list = field(default_factory=list)


HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)")


def read_source(path) -> str:
    """A file's text, decoded from its bytes as UTF-8, so neither the locale nor newline translation decides."""
    return Path(path).read_bytes().decode("utf-8")


def lines_of(text: str) -> list:
    """TEXT split at "\n" only, as patch splits it; a final newline ends the last line."""
    parts = text.split("\n")
    return parts[:-1] if parts and parts[-1] == "" else parts


def read_patch(path) -> str:
    """A patch file's text; refused if it holds a line break other than "\n", which patch would not split at."""
    text = read_source(path)
    for number, line in enumerate(lines_of(text), 1):
        for char in line:
            if char in LINE_BREAKS:
                raise LabError(f"{path}: line {number} holds U+{ord(char):04X}, a line break patch does not "
                               "split at")
    return text


def parse_patch(text: str) -> list:
    """Files and hunks; a hunk must hold exactly the lines its header counts, and an old count of zero is refused."""
    files = []
    hunk = None
    old_left = new_left = 0
    for number, line in enumerate(lines_of(text), 1):
        if hunk is not None and (old_left or new_left):
            if line.startswith("\\"):
                continue
            tag = line[:1] or " "
            if tag not in " -+":
                raise LabError(f"patch line {number}: the hunk at -{hunk.old_start} holds fewer lines than its "
                               f"header counts")
            old_left -= tag in " -"
            new_left -= tag in " +"
            if old_left < 0 or new_left < 0:
                raise LabError(f"patch line {number}: the hunk at -{hunk.old_start} holds more lines than its "
                               f"header counts")
            hunk.lines.append((tag, line[1:]))
            continue
        if line.startswith("\\"):
            continue
        if line.startswith("diff --git ") or line.startswith("index ") or line.startswith("--- "):
            hunk = None
        elif line.startswith("+++ "):
            path = line[4:].split("\t")[0]
            files.append(FileDiff(path[2:] if path.startswith("b/") else path))
            hunk = None
        elif line.startswith("@@"):
            m = HUNK.match(line)
            if not m or not files:
                raise LabError(f"patch line {number}: malformed hunk header: {line}")
            old_left = 1 if m.group(2) is None else int(m.group(2))
            new_left = 1 if m.group(4) is None else int(m.group(4))
            if old_left == 0:
                raise LabError(f"patch line {number}: a hunk with an old count of zero: {line}")
            hunk = Hunk(m.group(5), int(m.group(1)), int(m.group(3)))
            files[-1].hunks.append(hunk)
        else:
            raise LabError(f"patch line {number}: a line outside any hunk (more lines than a header counts?): "
                           f"{line!r}")
    if hunk is not None and (old_left or new_left):
        raise LabError(f"the hunk at -{hunk.old_start} holds fewer lines than its header counts")
    return files


def defined_name(line: str, tables: bool = False):
    """The function or struct (with TABLES, also the table) a top-level line begins to define, or None."""
    m = re.match(r"(?:static\s+)?(?:const\s+)?struct\s+(\w+)\s*\{\s*$", line)
    if m:
        return m.group(1)
    m = tables and re.match(r"(?:static\s+)?(?:const\s+)?struct\s+\w+\s+(\w+)(\[\])?\s*=\s*\{\s*$", line)
    if m:
        return m.group(1)
    if not re.match(r"[A-Za-z_]", line) or line.rstrip().endswith(";") or "(" not in line:
        return None
    head = line.split("(", 1)[0]
    if "=" in head:
        return None
    m = re.search(r"(\w+)\s*$", head)
    return m.group(1) if m else None


def _changed(text: str):
    for f in parse_patch(text):
        for h in f.hunks:
            yield f, h


def _substitute(line: str) -> str:
    for old, new in PORT_SUBSTITUTIONS:
        line = line.replace(old, new)
    return line


def _port_run(path: str, where: str, before, after, removed: list, added: list, counts: dict) -> list:
    """Check one run of consecutive changed lines outside the free functions."""
    sources = [line for line in removed if any(old in line for old, _ in PORT_SUBSTITUTIONS)]
    if sources:
        # Substitutions pair by position: the i-th removed line comes back as the i-th added line.
        if len(sources) != len(removed) or len(added) != len(removed):
            return [f"port run is not one substitution per line: {where}: removed {removed}, added {added}"]
        problems = []
        for old, new in zip(removed, added):
            bare = LAB_COMMENT.sub("", new)
            if bare == new or bare != _substitute(old):
                problems.append(f"port substitution does not match its removed line: {where}: -{old} +{new}")
        return problems
    if removed == ["struct pci_dev;"]:
        counts["declaration"] += 1
        if path != "ipu3-cio2.h" or len(added) != 1 or not _lab_comment_line(added[0]):
            return [f"port removes the forward declaration outside the header or without one lab comment: {where}"]
        return []
    if removed:
        return [f"port removes a line outside the boundary: {where}: -{line}" for line in removed]
    if tuple(added) == PORT_INCLUDE_BLOCK:
        counts["include"] += 1
        if path != "ipu3-cio2.c" or before is None or not before.startswith("#include ") or \
                (after is not None and after.startswith("#include")):
            return [f"port adds the include block anywhere but after the includes: {where}"]
        return []
    return [f"port adds a line outside the boundary: {where}: +{line}" for line in added
            if line.strip() and (line in PORT_INCLUDE_BLOCK or not _lab_comment_line(line))]


def _lab_comment_line(line: str) -> bool:
    """A complete comment holding lab:, closed on its own line, with nothing after it."""
    return COMMENT_LINE.fullmatch(line) is not None and "lab:" in line


def _closing_line(text: str, number: int) -> int:
    """The line of the brace that closes the first brace opened on or after line NUMBER."""
    code = _blank_code(text)
    offset = sum(len(line) + 1 for line in code.split("\n")[:number - 1])
    depth = 0
    for i in range(code.index("{", offset), len(code)):
        depth += {"{": 1, "}": -1}.get(code[i], 0)
        if depth == 0:
            return code.count("\n", 0, i) + 1
    raise LabError(f"no closing brace for line {number}")


def _find_free_regions(pristine: dict):
    """({file: [(first line, last line)]}, problems) of the free places of the pinned files."""
    regions = {"ipu3-cio2.c": [], "ipu3-cio2.h": []}
    problems = []
    source = pristine["ipu3-cio2.c"]
    spans = list(functions(source))
    for name in PINNED_FREE_FUNCTIONS:
        found = [(first, last) for function, first, last in spans if function == name]
        if len(found) != 1:
            problems.append(f"pinned ipu3-cio2.c defines {name} {len(found)} times, expected once")
        else:
            regions["ipu3-cio2.c"].append(found[0])
    lines = lines_of(source)
    starts = [i + 1 for i, line in enumerate(lines) if defined_name(line, tables=True) == PINNED_TAIL[0]]
    ends = [i + 1 for i, line in enumerate(lines) if line == PINNED_TAIL[1]]
    if len(starts) != 1 or len(ends) != 1 or starts[0] > ends[0]:
        problems.append(f"pinned ipu3-cio2.c holds the driver tail {PINNED_TAIL} {len(starts)} and {len(ends)} "
                        f"times, expected once each in order")
    else:
        regions["ipu3-cio2.c"].append((starts[0], ends[0]))
    header = pristine["ipu3-cio2.h"]
    found = [i + 1 for i, line in enumerate(lines_of(header)) if defined_name(line) == PINNED_FREE_STRUCT]
    if len(found) != 1:
        problems.append(f"pinned ipu3-cio2.h defines struct {PINNED_FREE_STRUCT} {len(found)} times, expected once")
    else:
        regions["ipu3-cio2.h"].append((found[0], _closing_line(header, found[0])))
    return regions, problems


def free_regions(pristine: dict) -> dict:
    return _find_free_regions(pristine)[0]


def check_port(text: str, complete: bool = False, pristine=None) -> list:
    """Outside the free places, the port changes only the boundary, each part in its own place.

    Outside the free places, each run of consecutive changed lines is one of: substitutions paired
    by position, the header's forward declaration replaced by one lab comment, the include block
    right after the last include, or complete lab comment lines. Each region appears at most once;
    with COMPLETE, exactly once.

    With PRISTINE ({file name: pinned text}) the patch's description of itself counts for nothing:
    every context and removed line must equal the pinned line at its position, a run is free only
    when the pinned positions it touches lie in one free region of the pinned file, and the include
    block must follow the pinned file's last #include. The hunk header is not read.
    """
    problems = []
    counts = {"include": 0, "declaration": 0}
    regions = None
    if pristine is not None:
        regions, problems = _find_free_regions(pristine)
    for f, h in _changed(text):
        if pristine is not None:
            if f.path not in pristine:
                problems.append(f"port names {f.path}, which is not a pinned file")
                continue
            problems += _check_anchored_hunk(f.path, h, lines_of(pristine[f.path]), regions[f.path], counts)
            continue
        # Without the pinned files the free region comes from the hunk header, which patch never
        # checks; materialize proves every position against the pinned files.
        current = defined_name(h.header, tables=True)
        old_no = h.old_start - 1
        before = None
        removed, added = [], []
        start = None
        for tag, line in h.lines + [(" ", None)]:
            if tag == " ":
                if removed or added:
                    where = f"{f.path} @@ {h.header} (run at old line {start})"
                    problems += _port_run(f.path, where, before, line, removed, added, counts)
                    removed, added, start = [], [], None
                if line is not None:
                    old_no += 1
                    before = line
                    current = defined_name(line) or current
                continue
            if tag == "-":
                old_no += 1
                current = defined_name(line) or current
            if start is None:
                start = old_no + (0 if tag == "-" else 1)
            if current in PORT_FREE:
                continue
            (removed if tag == "-" else added).append(line)
    for region, count in counts.items():
        if count > 1 or (complete and count != 1):
            problems.append(f"port has the {region} region {count} times, expected once")
    return problems


def _check_anchored_hunk(path: str, h: Hunk, pinned: list, regions: list, counts: dict) -> list:
    problems = []
    last_include = max((i + 1 for i, line in enumerate(pinned) if line.startswith("#include")), default=None)
    pos = h.old_start  # the next pinned line this hunk consumes
    before = before_no = None
    removed, added, removed_at = [], [], []
    run_at = None
    for tag, line in h.lines + [(" ", None)]:
        if tag in " -" and line is not None:
            if pos > len(pinned) or pinned[pos - 1] != line:
                problems.append(f"{path} hunk at -{h.old_start}: {'context' if tag == ' ' else 'removed'} line "
                                f"{line!r} differs from pinned line {pos}")
        if tag == " ":
            if removed or added:
                first, last = (removed_at[0], removed_at[-1]) if removed_at else (run_at - 1, run_at)
                if not any(start <= first and last <= end for start, end in regions):
                    where = f"{path} hunk at -{h.old_start} (run at pinned line {run_at})"
                    included = counts["include"]
                    problems += _port_run(path, where, before, line, removed, added, counts)
                    if counts["include"] > included and before_no != last_include:
                        problems.append(f"port include block follows pinned line {before_no}, not the last "
                                        f"#include at {last_include}: {where}")
                removed, added, removed_at, run_at = [], [], [], None
            if line is not None:
                before, before_no = line, pos
                pos += 1
            continue
        if run_at is None:
            run_at = pos
        if tag == "-":
            removed.append(line)
            removed_at.append(pos)
            pos += 1
        else:
            added.append(line)
    return problems


def check_lab_comments(text: str) -> list:
    return [f"port hunk without a lab: comment: {f.path} @@ {h.header}" for f, h in _changed(text)
            if not any(tag == "+" and "lab:" in line for tag, line in h.lines)]


def _neutral(line: str) -> bool:
    """A line that states no statement: blank, brace, include, table header or initializer."""
    s = line.strip()
    return (not s or re.fullmatch(r"[{}][;,]?", s) is not None or s.startswith("#include ") or
            re.fullmatch(r"\.\w+\s*=\s*&?\w+,?", s) is not None or
            re.fullmatch(r"(static\s+)?(const\s+)?struct\s+\w+(\s+\w+(\[\])?\s*=)?\s*\{", s) is not None)


def check_removals(text: str) -> list:
    return [f"instrumentation removes a statement: {f.path} @@ {h.header}: -{line}"
            for f, h in _changed(text) for tag, line in h.lines if tag == "-" and not _neutral(line)]


def _balance(line: str) -> int:
    line = re.sub(r'"(\\.|[^"\\])*"', '""', line)
    return line.count("(") - line.count(")")


def _calls(lines) -> list:
    keywords = {"if", "return", "sizeof", "while", "for", "switch"}
    return [name for line in lines
            for name in re.findall(r"\b([A-Za-z_]\w*)\s*\(", re.sub(r'"(\\.|[^"\\])*"', '""', line))
            if name not in keywords]


def check_additions(text: str) -> list:
    problems = []
    for f, h in _changed(text):
        open_call = 0
        function = None  # a function whose definition this hunk adds
        body = None
        for tag, line in h.lines:
            if tag != "+":
                if function is not None:
                    problems.append(f"instrumentation splits the definition of {function}: {f.path}")
                    function = None
                continue
            where = f"{f.path} @@ {h.header}: +{line}"
            if PORT_ONLY.search(line):
                problems.append(f"instrumentation names what only one source has: {where}")
            name = defined_name(line)
            if name is not None and function is None and not line.startswith("struct"):
                function, body = name, []
                if name not in WRAPPERS and "lab_" not in name:
                    problems.append(f"instrumentation defines a function without a lab name: {where}")
                continue
            if function is not None:
                if line == "}":
                    if function in WRAPPERS:
                        problems += _check_wrapper(function, body, f.path)
                    function = None
                else:
                    body.append(line)
                continue
            if open_call > 0:
                open_call += _balance(line)
                continue
            if _neutral(line):
                continue
            if "lab_" not in line:
                problems.append(f"instrumentation adds a line without a lab name: {where}")
                continue
            open_call = max(_balance(line), 0)
        if function is not None:
            problems.append(f"instrumentation leaves the definition of {function} open: {f.path}")
    return problems


def _check_wrapper(name: str, body: list, path: str) -> list:
    pinned, log = WRAPPERS[name]
    calls = _calls(line for line in body if line != "{")
    expected = sorted(c for c in (pinned, log) if c)
    made = sorted(c for c in calls if c not in WRAPPER_ACCESSORS)
    if made != expected:
        return [f"wrapper {name} in {path} calls {made}, expected {expected}"]
    return []


def check_context(text: str) -> list:
    problems = []
    for f, h in _changed(text):
        runs, run = [], 0
        for tag, _ in h.lines:
            if tag == " ":
                run += 1
            else:
                runs.append(run)
                run = 0
        runs.append(run)
        if runs[0] > 2 or runs[-1] > 2 or any(r > 4 for r in runs[1:-1]):
            problems.append(f"hunk with more than two lines of context: {f.path} @@ {h.header}")
    return problems


def _blank_code(text: str) -> str:
    """The text with comments, strings, character constants and preprocessor lines blanked, newlines kept."""
    blank = lambda part: re.sub(r"[^\n]", " ", part)  # noqa: E731
    out = []
    i, n = 0, len(text)
    while i < n:
        if text.startswith("/*", i):
            k = text.find("*/", i + 2)
            k = n if k < 0 else k + 2
        elif text.startswith("//", i):
            k = text.find("\n", i)
            k = n if k < 0 else k
        elif text[i] in "\"'":
            k = i + 1
            while k < n and text[k] != text[i] and text[k] != "\n":
                k += 2 if text[k] == "\\" else 1
            k = min(k, n)
            out.append(text[i] + blank(text[i + 1:k]) + text[k:k + 1])
            i = k + 1
            continue
        else:
            out.append(text[i])
            i += 1
            continue
        out.append(blank(text[i:k]))
        i = k
    lines = "".join(out).split("\n")
    directive = False
    for j, line in enumerate(lines):
        if directive or line.lstrip().startswith("#"):
            directive = line.rstrip().endswith("\\")
            lines[j] = " " * len(line)
    return "\n".join(lines)


def _functions(text: str):
    code = _blank_code(text)
    depth, last, start = 0, 0, None
    for i, c in enumerate(code):
        if c == "{":
            if depth == 0:
                head = code[last:i].rstrip()
                start = None
                if head.endswith(")"):
                    level, j = 0, len(head) - 1
                    while j >= 0:
                        level += {")": 1, "(": -1}.get(head[j], 0)
                        if level == 0:
                            break
                        j -= 1
                    m = re.search(r"(\w+)\s*$", head[:j])
                    if m and "=" not in head[:j]:
                        start = (m.group(1), last + m.start(1), i)
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                if start:
                    yield start[0], start[1], start[2], i
                last = i + 1
        elif c == ";" and depth == 0:
            last = i + 1


def functions(text: str):
    """(name, line of the name, line of the closing brace) of each function definition, 1-based."""
    for name, at, _, end in _functions(text):
        yield name, text.count("\n", 0, at) + 1, text.count("\n", 0, end) + 1


def function_bodies(text: str):
    for name, _, brace, end in _functions(text):
        yield name, text[brace:end + 1]


def check_hooks(text: str) -> list:
    spans = list(functions(text))
    problems = []

    def enclosing(number):
        inside = [name for name, first, last in spans if first <= number <= last]
        return inside[-1] if inside else None

    lines = text.split("\n")
    for function, fragment in HOOKS:
        found = [i + 1 for i, line in enumerate(lines) if fragment in line]
        if len(found) != 1:
            problems.append(f"hook {fragment!r} found {len(found)} times")
        elif enclosing(found[0]) != function:
            problems.append(f"hook {fragment!r} sits in {enclosing(found[0])}, not {function}")
    for i, code in enumerate(_blank_code(text).split("\n")):
        line = lines[i]
        if LOG_CALL.search(code) and not any(fragment in line for _, fragment in HOOKS):
            problems.append(f"log call outside the hook table at line {i + 1}: {line.strip()}")
    return problems


def check_patches(port=PORT_PATCH, instrumentation=INSTRUMENTATION_PATCH) -> list:
    port = read_patch(port)
    instrumentation = read_patch(instrumentation)
    return (check_port(port, complete=True) + check_lab_comments(port) + check_context(port) +
            check_removals(instrumentation) + check_additions(instrumentation) + check_context(instrumentation))


def _cleanup(out: Path):
    for name in FILES:
        for suffix in ("", ".orig", ".rej"):
            (out / (name + suffix)).unlink(missing_ok=True)


def apply(pinned, out, patches, backups_ok: bool = False) -> None:
    """Copy the two pristine files from PINNED into OUT and apply PATCHES in order; never write PINNED."""
    src = Path(pinned).resolve() / DRIVER_DIR
    out = Path(out).resolve()
    if not out.is_dir():
        raise LabError(f"output directory {out} does not exist")
    for name in FILES:
        for suffix in ("", ".orig", ".rej"):
            if (out / (name + suffix)).exists():
                raise LabError(f"{out / (name + suffix)} already exists")
    for patch in patches:
        read_patch(patch)
    try:
        for name in FILES:
            data = (src / name).read_bytes()
            with open(out / name, "xb") as target:
                target.write(data)
        for patch in patches:
            run = subprocess.run(
                ("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-d", str(out), "-i", str(Path(patch).resolve())),
                capture_output=True, text=True, timeout=60)
            stray = sorted(p.name for p in out.iterdir() if p.suffix == ".rej" or
                           (p.suffix == ".orig" and not backups_ok))
            if run.returncode or stray:
                raise LabError(f"{Path(patch).name} did not apply exactly (status {run.returncode}, left {stray}):\n"
                               f"{run.stdout}{run.stderr}")
            if backups_ok:
                for name in FILES:
                    (out / (name + ".orig")).unlink(missing_ok=True)
    except BaseException:
        _cleanup(out)
        raise


def materialize(pinned, out, port=PORT_PATCH, instrumentation=INSTRUMENTATION_PATCH) -> None:
    source = Path(pinned) / DRIVER_DIR
    problems = check_port(read_patch(port), complete=True,
                          pristine={name: read_source(source / name) for name in FILES})
    if problems:
        raise LabError("\n".join(problems))
    apply(pinned, out, (port, instrumentation))
    problems = check_hooks(read_source(Path(out) / "ipu3-cio2.c"))
    if problems:
        _cleanup(Path(out).resolve())
        raise LabError("\n".join(problems))


def check_pristine(pinned, work) -> None:
    """Apply only the instrumentation to the pristine files: its context is what the port leaves alone.

    The instrumentation is cut against the ported files, so on the pristine ones its hunks land at an
    offset and patch keeps a backup; that backup is expected here and removed.
    """
    work = Path(work)
    if work.exists() and (not work.is_dir() or any(work.iterdir())):
        raise LabError(f"{work} is not a new empty directory")
    work.mkdir(exist_ok=True)
    apply(pinned, work, (INSTRUMENTATION_PATCH,), backups_ok=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    m = sub.add_parser("materialize")
    m.add_argument("pinned")
    m.add_argument("out")
    sub.add_parser("check")
    p = sub.add_parser("check-pristine")
    p.add_argument("pinned")
    p.add_argument("work")
    args = parser.parse_args(argv)
    try:
        if args.command == "materialize":
            materialize(args.pinned, args.out)
        elif args.command == "check":
            problems = check_patches()
            if problems:
                raise LabError("\n".join(problems))
        else:
            check_pristine(args.pinned, args.work)
    except (LabError, OSError, subprocess.SubprocessError) as e:
        print(f"lab_cio2: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

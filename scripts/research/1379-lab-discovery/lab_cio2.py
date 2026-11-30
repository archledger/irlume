"""Produce the lab CIO2 driver from the pinned ipu3-cio2 source and two patches, and check the patches.

materialize PINNED OUT    copy the pinned ipu3-cio2.c and .h into OUT, apply cio2-port.patch, then
                          cio2-instrumentation.patch, and require every hook in its function
check                     the checks that need only the two patch files
check-pristine PINNED WORK  require the instrumentation patch to apply to the pristine files in WORK, with
                          every hook in its function there

PINNED is only read. Nothing edits a materialized file by hand. materialize proves the port boundary
on the files the port patch produced, compared line by line with the pinned ones; check reads only the
patch text and trusts its hunk headers, as the plan defines it.
"""

from dataclasses import dataclass, field
import argparse
import difflib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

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
# Where the produced files may differ freely from the pinned ones: these definitions of
# ipu3-cio2.c from the line that names each to its closing brace, the driver tail from the line
# that begins cio2_pci_id_table through the module_pci_driver line, and struct cio2_device of
# ipu3-cio2.h. Each must be in the pinned file exactly once. The guarantee is about text: a line
# inside a free region (a #define, a brace that closes the function early) still reaches the code after it.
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
# The only statements a wrapper body may hold: a declaration initialized by one call, a test of a plain
# name, a call statement and a return of nothing, a name or one call; calls take arguments without calls.
WRAPPER_LINE = re.compile(r"\s*(?:\{|(?:struct\s+)?\w+\s+\*?\w+\s*=\s*\w+\([^;()]*\);|if \(!?\w+\)|"
                          r"\w+\([^;()]*\);|return(?: \w+| \w+\([^;()]*\))?;)?\s*")
# An initializer line: the instrumentation may add one only when its value is a wrapper or a lab symbol.
INITIALIZER = re.compile(r"\.\w+\s*=\s*&?(\w+),?")
# Names that differ between the pristine and the ported driver; no instrumentation line uses them.
PORT_ONLY = re.compile(r"pci_dev|\bpdev\b|cio2->dev\b|cio2->irq\b")

# Where each log hook must sit in the materialized ipu3-cio2.c: (function, a fragment of its line). A
# fragment listed for several functions is found once in each.
STAGE = 'book2_lab_record(dev, "stage cio2 %u %u '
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
    # The stage records of the start and the stop.
    ("cio2_vb2_start_streaming", STAGE + 'sensor-start ok"'),
    ("cio2_vb2_start_streaming", STAGE + "sensor-start error "),
    ("cio2_vb2_stop_streaming", STAGE + 'sensor-stop returned"'),
    ("cio2_hw_exit", STAGE + 'receiver-disable enter"'),
    ("cio2_hw_exit", STAGE + 'receiver-readback ok"'),
    ("cio2_hw_exit", STAGE + "receiver-readback stuck "),
    ("cio2_hw_exit", STAGE + 'dma-halt ok"'),
    ("cio2_hw_exit", STAGE + 'dma-halt timeout"'),
    ("cio2_hw_exit", STAGE + "all-port-abort "),
    ("cio2_vb2_return_all_buffers", 'book2_lab_record(q->subdev.dev, "stage cio2 %u %u buffers-returned '),
    ("cio2_vb2_start_streaming", STAGE + 'pipeline-stop"'),
    ("cio2_vb2_stop_streaming", STAGE + 'pipeline-stop"'),
    ("cio2_vb2_start_streaming", STAGE + "terminal "),
    ("cio2_vb2_stop_streaming", STAGE + "terminal "),
)
LOG_CALL = re.compile(r"\bbook2_lab_(?!cio2_)\w+")
# check-pristine reads the pristine driver's names of the functions the port renames as the port names them.
PRISTINE_NAMES = {"cio2_pci_probe": "cio2_probe"}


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
    data = Path(path).read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise LabError(f"{path}: not valid UTF-8 (byte {e.start})") from None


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


def _section_file(line: str, number: int) -> str:
    """The file a --- or +++ line names once patch -p1 removes its first path component."""
    path = line[4:].split("\t")[0]
    name = path.split("/", 1)[1] if "/" in path else None
    if name not in FILES:
        raise LabError(f"patch line {number}: {line[:3]} names {path!r}, not one of {', '.join(FILES)} under a "
                       f"first directory")
    return name


INDEX = re.compile(r"index [0-9a-f]+\.\.[0-9a-f]+(?: [0-7]{6})?")


def _diff_git_file(line: str, number: int) -> str:
    """The pinned file a diff --git line names, as exactly diff --git a/F b/F."""
    for name in FILES:
        if line == f"diff --git a/{name} b/{name}":
            return name
    raise LabError(f"patch line {number}: a diff --git line that is not diff --git a/F b/F for one of "
                   f"{', '.join(FILES)}: {line!r}")


def parse_patch(text: str) -> list:
    """Files and hunks, refused unless the patch keeps to one grammar, so that patch reads it one way.

    A section is: an optional diff --git a/F b/F line, an optional index line, --- a/F, +++ b/F, then one
    or more hunks, with F the same pinned file throughout (after -p1 removes the first path component).
    Each file has at most one section, since patch applies a second one to the file the first already
    changed. A hunk holds exactly the lines its header counts, an old count of zero is refused, and a \\
    line may only end a hunk. Any other line is refused.
    """
    files = []
    hunk = None
    old_left = new_left = 0
    # Where the section header stands: None between sections (or in hunks), "diff" after a diff --git
    # line, "index" after its index line, "old" after ---, "new" after +++ until the first hunk.
    state, named = None, None
    ended = False  # the previous line was the last line of a hunk
    for number, line in enumerate(lines_of(text), 1):
        if hunk is not None and (old_left or new_left):
            if line.startswith("\\"):
                raise LabError(f"patch line {number}: a \\ line inside a hunk, at -{hunk.old_start}")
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
            ended = not (old_left or new_left)
            continue
        if state == "old":
            if not line.startswith("+++ "):
                raise LabError(f"patch line {number - 1}: a --- line without a +++ line after it")
            name = _section_file(line, number)
            if name != named:
                raise LabError(f"patch line {number}: --- and +++ name different files: {named}, {name}")
            if any(f.path == name for f in files):
                raise LabError(f"patch line {number}: a second section for {name}")
            files.append(FileDiff(name))
            state = "new"
            continue
        if line.startswith("\\"):
            if not ended:
                raise LabError(f"patch line {number}: a \\ line that ends no hunk")
            ended = False
            continue
        ended = False
        if line.startswith("@@"):
            if state in ("diff", "index") or not files:
                raise LabError(f"patch line {number}: a hunk header before its section's --- and +++ lines")
            m = HUNK.match(line)
            if not m:
                raise LabError(f"patch line {number}: malformed hunk header: {line}")
            old_left = 1 if m.group(2) is None else int(m.group(2))
            new_left = 1 if m.group(4) is None else int(m.group(4))
            if old_left == 0:
                raise LabError(f"patch line {number}: a hunk with an old count of zero: {line}")
            hunk = Hunk(m.group(5), int(m.group(1)), int(m.group(3)))
            files[-1].hunks.append(hunk)
            state = None
            continue
        if state == "new":
            raise LabError(f"patch line {number - 1}: a section without a hunk")
        if line.startswith("diff --git "):
            if state is not None:
                raise LabError(f"patch line {number}: a diff --git line ends a section header without --- and +++")
            state, named = "diff", _diff_git_file(line, number)
            hunk = None
        elif line.startswith("index "):
            if state != "diff" or not INDEX.fullmatch(line):
                raise LabError(f"patch line {number}: an index line that does not follow a diff --git line or "
                               f"is malformed: {line!r}")
            state = "index"
        elif line.startswith("--- "):
            name = _section_file(line, number)
            if state in ("diff", "index") and name != named:
                raise LabError(f"patch line {number}: --- names {name} after diff --git named {named}")
            state, named = "old", name
            hunk = None
        elif line.startswith("+++ "):
            raise LabError(f"patch line {number}: a +++ line without a --- line before it")
        else:
            raise LabError(f"patch line {number}: a line outside any hunk (more lines than a header counts?): "
                           f"{line!r}")
    if state == "old":
        raise LabError("the patch ends with a --- line without a +++ line after it")
    if state is not None:
        raise LabError("the patch ends inside a section header")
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


def check_port(text: str, complete: bool = False) -> list:
    """The plan's text check: outside the free functions, the port changes only the boundary.

    Outside a hunk whose header (or a definition line within it) names a free function, each run of
    consecutive changed lines is one of: substitutions paired by position, the header's forward
    declaration replaced by one lab comment, the include block right after an include, or complete lab
    comment lines. Each region appears at most once; with COMPLETE, exactly once.
    """
    problems = []
    counts = {"include": 0, "declaration": 0}
    for f, h in _changed(text):
        # The free region comes from the hunk header, which patch never checks: this check cannot tell a
        # forged header. materialize proves the boundary on the produced files, where no header is read.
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
    return problems + _region_counts(counts, complete)


def _region_counts(counts: dict, complete: bool) -> list:
    return [f"port has the {region} region {count} times, expected once" for region, count in counts.items()
            if count > 1 or (complete and count != 1)]


def check_ported(pinned: dict, ported: dict, complete: bool = False) -> list:
    """The port boundary proved on the produced files ({file name: text}), with nothing read from a patch.

    Each file is aligned with its pinned original line by line. A run of lines that differ is free only
    when the pinned lines it touches lie inside one free region of the pinned file: its first and last
    removed lines, or for an insertion the pinned lines on both sides. Any other run must be one the
    boundary allows (see _port_run); the include block must follow the pinned file's last #include.
    """
    regions, problems = _find_free_regions(pinned)
    counts = {"include": 0, "declaration": 0}
    for path in FILES:
        old, new = lines_of(pinned[path]), lines_of(ported[path])
        if pinned[path].endswith("\n") != ported[path].endswith("\n"):
            problems.append(f"{path}: the produced file's final newline differs from the pinned file's")
        last_include = max((i + 1 for i, line in enumerate(old) if line.startswith("#include")), default=None)
        # A change that closes a free function early may be paired with the pinned brace and refused: it fails closed.
        matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                continue
            if i2 > i1:
                first, last = i1 + 1, i2
                where = f"{path} pinned lines {first}-{last}"
            else:
                first, last = i1, i1 + 1
                where = f"{path} after pinned line {i1}"
            if any(start <= first and last <= end for start, end in regions[path]):
                continue
            before = old[i1 - 1] if i1 > 0 else None
            after = old[i2] if i2 < len(old) else None
            included = counts["include"]
            problems += _port_run(path, where, before, after, old[i1:i2], new[j1:j2], counts)
            if counts["include"] > included and (i2 > i1 or i1 != last_include):
                problems.append(f"port include block follows pinned line {i1}, not the last #include at "
                                f"{last_include}: {where}")
    return problems + _region_counts(counts, complete)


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


LITERAL = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def _blank_literals(line: str) -> str:
    """LINE with each string literal and character constant emptied, so its characters count for nothing."""
    return LITERAL.sub(lambda m: m.group(0)[0] * 2, line)


def _balance(line: str) -> int:
    line = _blank_literals(line)
    return line.count("(") - line.count(")")


def _code(line: str, in_comment: bool = False) -> tuple:
    """(LINE without its comments, whether a /* comment is still open at its end, whether a */ closes no comment).

    Each /* */ comment becomes a space, an unclosed /* hides the rest of the line and stays open for the
    next one, a // ends the line. IN_COMMENT says a comment opened on an earlier line is still open.
    Strings and character constants are kept, so comment marks inside them stay text.
    """
    out, i, n = [], 0, len(line)
    stray = False
    if in_comment:
        k = line.find("*/")
        if k < 0:
            return "", True, False
        i = k + 2
    while i < n:
        if line[i] in "\"'":
            k = i + 1
            while k < n and line[k] != line[i]:
                k += 2 if line[k] == "\\" else 1
            out.append(line[i:k + 1])
            i = k + 1
        elif line.startswith("/*", i):
            k = line.find("*/", i + 2)
            if k < 0:
                return "".join(out), True, stray
            out.append(" ")
            i = k + 2
        elif line.startswith("*/", i):
            stray = True
            out.append(" ")
            i += 2
        elif line.startswith("//", i):
            break
        else:
            out.append(line[i])
            i += 1
    return "".join(out), False, stray


def _after_statement(code: str) -> str:
    """What follows the first semicolon outside parentheses, strings and character constants of the comment-free
    CODE."""
    code = _blank_literals(code)
    depth = 0
    for i, char in enumerate(code):
        depth += {"(": 1, ")": -1}.get(char, 0)
        if char == ";" and depth <= 0:
            return code[i + 1:]
    return ""


def _after_close(code: str, depth: int):
    """What follows the parenthesis that closes DEPTH open ones on the comment-free CODE, or None if none does."""
    code = _blank_literals(code)
    for i, char in enumerate(code):
        depth += {"(": 1, ")": -1}.get(char, 0)
        if depth == 0:
            return code[i + 1:]
    return None


def _calls(lines) -> list:
    keywords = {"if", "return", "sizeof", "while", "for", "switch"}
    return [name for line in lines
            for name in re.findall(r"\b([A-Za-z_]\w*)\s*\(", _blank_literals(line))
            if name not in keywords]


# A preprocessor line, # or its digraph %: first.
DIRECTIVE = re.compile(r"\s*(?:#|%:)\s*(\w*)")
# The pragma operator, a preprocessor line without a #.
PRAGMA = re.compile(r"\b_Pragma\b")


# The one preprocessor line the instrumentation adds, by this spelling, outside any function, once.
THE_INCLUDE = '#include "book2_lab_log.h"'
# The digraphs that stand for a brace or a #; trigraphs are off in the kernel's GNU dialect.
DIGRAPHS = (("<%", "{"), ("%>", "}"), ("%:", "#"))
# Keywords that continue or redirect a pinned statement; an added line outside a function never starts with one.
STATEMENT_KEYWORDS = frozenset(("else", "for", "while", "do", "switch", "case", "default", "goto", "return", "break",
                                "continue"))
LABEL = re.compile(r"\s*[A-Za-z_]\w*\s*:\s*")
# A line that is comment text: it opens a comment, or continues one in the * style.
COMMENT_TEXT = re.compile(r"\s*(?:/\*|//|\*(?:/|\s|$))")


def _structure(code: str) -> str:
    """CODE (comments already stripped) with literals blanked and digraph braces and # spelled plainly."""
    code = _blank_literals(code)
    for digraph, plain in DIGRAPHS:
        code = code.replace(digraph, plain)
    return code


def _ends_statement(line: str) -> bool:
    """Whether an added run may begin after LINE, a context or removed line: it ends a statement or a block,
    is a plain label, a comment line or a preprocessor line."""
    if COMMENT_TEXT.match(line):
        return True
    code = _structure(_code(line)[0])
    if not code.strip() or DIRECTIVE.match(code):
        return True
    return code.rstrip().endswith((";", "{", "}")) or LABEL.fullmatch(code) is not None


def check_additions(text: str) -> list:
    """The added-line rule of the instrumentation patch.

    Every added line is read by its code: comments stripped (a block comment must open and close within its
    run of added lines) and, for its structure, literals blanked and digraphs spelled plainly. No added line
    ends in a backslash, follows a pinned line that does, or is a preprocessor line other than the one
    #include (the pragma operator included). Over each run of added lines, parentheses and braces balance and
    never close what the run did not open; the run begins where a pinned statement ended and ends a statement
    itself; an added function's body runs from its brace to the brace that closes it. So no added text changes
    how the compiler reads a pinned line.
    """
    problems = []
    includes = 0
    for f, h in _changed(text):
        hunk = f"{f.path} @@ {h.header}"
        if not h.lines or h.lines[0][0] != " ":
            problems.append(f"instrumentation hunk has no leading context line: {hunk}")
        open_call = 0
        function = None  # a function whose definition this hunk adds
        awaiting = False  # its header is read and its opening brace is not
        base = 0  # the run's brace count before its header
        body = None
        in_comment = False
        continued = False  # the last context line ends in a backslash
        previous = None  # the nearest non-blank context or removed line
        run = None  # the run of added lines being read

        def end_run():
            if run["parens"]:
                problems.append(f"instrumentation leaves a call open after its added lines: {hunk}")
            if run["braces"]:
                problems.append(f"instrumentation leaves a brace open after its added lines: {hunk}")
            outside = run["outside"]
            initializers = bool(outside) and all(INITIALIZER.fullmatch(s.strip()) for s in outside)
            before = run["previous"]
            if before is None:
                problems.append(f"instrumentation adds lines with no line before them: {hunk}")
            elif initializers:
                if not _structure(_code(before)[0]).rstrip().endswith((",", "{")):
                    problems.append(f"instrumentation adds initializers outside an initializer list: {hunk}")
            elif not _ends_statement(before):
                problems.append(f"instrumentation adds lines inside a pinned statement: {hunk}: {before.strip()}")
            last = run["last"]
            if last is not None and not initializers and not (
                    last.rstrip().endswith((";", "{", "}")) or LABEL.fullmatch(last)):
                problems.append(f"instrumentation leaves its added lines in an unfinished statement: {hunk}: "
                                f"{last.strip()}")
            # A label that ends the run labels the pinned statement after it, so the run must have ended its own
            # statement before the label: otherwise that pinned statement completes an added one.
            penultimate = run["penultimate"]
            if last is not None and LABEL.fullmatch(last) and penultimate is not None and \
                    not penultimate.rstrip().endswith((";", "{", "}")):
                problems.append(f"instrumentation ends its added lines with a label after an unfinished statement: "
                                f"{hunk}: {penultimate.strip()}")

        for tag, line in h.lines + [(" ", None)]:
            if tag == " " and run is not None:
                end_run()
                run = None
            if tag == "+":
                code, in_comment, stray = _code(line, in_comment)
                if stray:
                    problems.append(f"instrumentation closes a comment no added line opened: {hunk}: +{line}")
            elif tag == " " and in_comment:
                problems.append(f"instrumentation leaves a comment open after its added lines: {hunk}")
                in_comment = False
            if line is None:
                break
            if tag != "+":
                if tag == " ":
                    continued = _blank_literals(line).rstrip().endswith("\\")
                    open_call = 0
                elif (directive := DIRECTIVE.match(_structure(_code(line)[0]))) and directive[1] == "include":
                    problems.append(f"instrumentation removes an #include: {hunk}: -{line}")
                if line.strip():
                    previous = line
                if function is not None:
                    problems.append(f"instrumentation splits the definition of {function}: {f.path}")
                    function = None
                continue
            where = f"{hunk}: +{line}"
            if run is None:
                run = {"parens": 0, "braces": 0, "outside": [], "last": None, "penultimate": None,
                       "previous": previous}
            if continued:
                problems.append(f"instrumentation adds a line to a continued pinned line: {where}")
                continued = False
            if PORT_ONLY.search(line):
                problems.append(f"instrumentation names what only one source has: {where}")
            if _blank_literals(line).rstrip().endswith("\\"):
                problems.append(f"instrumentation continues a line onto the next: {where}")
            structure = _structure(code)
            if DIRECTIVE.match(structure):
                includes += 1
                if line != THE_INCLUDE or function is not None or includes > 1:
                    problems.append(f"instrumentation adds a preprocessor line other than its one #include: {where}")
                continue
            if PRAGMA.search(structure):
                problems.append(f"instrumentation adds a pragma: {where}")
                continue
            if function is not None and awaiting and structure.strip() != "{":
                problems.append(f"instrumentation adds a line between the header of {function} and its brace: "
                                f"{where}")
                function, awaiting = None, False
            # A header is read from the text before its brace, so a statement after the brace cannot hide it.
            opening = structure.find("{")
            head = structure[:opening] if opening >= 0 and structure[:opening].rstrip().endswith(")") else structure
            header = function is None and defined_name(head) is not None and not structure.startswith("struct")
            if header:
                function, body, base, awaiting = defined_name(head), [], run["braces"], True
                if function not in WRAPPERS and "lab_" not in function:
                    problems.append(f"instrumentation defines a function without a lab name: {where}")
            in_function = function is not None and not header
            # Count parentheses and braces over the run; an added function ends at the brace that closes it.
            closed = None
            for i, char in enumerate(structure):
                if char in "()":
                    run["parens"] += 1 if char == "(" else -1
                    if run["parens"] < 0:
                        problems.append(f"instrumentation closes a parenthesis no added line opened: {where}")
                        run["parens"] = 0
                elif char in "{}":
                    run["braces"] += 1 if char == "{" else -1
                    if run["braces"] < 0:
                        problems.append(f"instrumentation closes a brace no added line opened: {where}")
                        run["braces"] = 0
                    if function is not None and char == "{" and awaiting:
                        awaiting = False
                    elif function is not None and char == "}" and not awaiting and run["braces"] == base \
                            and closed is None:
                        closed = i
            if structure.strip():
                run["penultimate"], run["last"] = run["last"], structure
            if header:
                # A header line ends at its parameter list or at its opening brace; a body or a statement on the
                # header line would escape the body checks below.
                brace = structure.find("{")
                if (not structure.rstrip().endswith(")")) if brace < 0 else structure[brace + 1:].strip():
                    problems.append(f"instrumentation adds a function header that does not end at its parenthesis "
                                    f"or its brace: {where}")
                if closed is not None:
                    function = None
                continue
            if in_function:
                if closed is None:
                    body.append(structure)
                    continue
                if structure[:closed].strip():
                    body.append(structure[:closed])
                if structure[closed + 1:].strip():
                    problems.append(f"instrumentation adds text after the body of {function}: {where}")
                if function in WRAPPERS:
                    problems += _check_wrapper(function, body, f.path)
                function = None
                continue
            if structure.strip():
                run["outside"].append(structure)
                if structure.lstrip().startswith("{"):
                    problems.append(f"instrumentation adds a line that starts with a brace: {where}")
                first = re.match(r"\s*([A-Za-z_]\w*)", structure)
                if first and first[1] in STATEMENT_KEYWORDS:
                    problems.append(f"instrumentation adds a line that starts with {first[1]}: {where}")
            if open_call > 0:
                rest = _after_close(code, open_call)
                if rest is None:
                    open_call += _balance(code)
                    continue
                open_call = 0
                if rest.strip() not in ("", ";"):
                    problems.append(f"instrumentation adds a statement after a continued call: {where}")
                continue
            if not line.strip():
                continue
            initializer = INITIALIZER.fullmatch(structure.strip())
            if initializer:
                if initializer[1] not in WRAPPERS and "lab_" not in initializer[1]:
                    problems.append(f"instrumentation adds an initializer naming neither a wrapper nor a lab "
                                    f"symbol: {where}")
                continue
            if structure.strip() and _neutral(code):
                continue
            # A whole comment line is judged as written; any other line by its code, outside its comments.
            if "lab_" not in (code if code.strip() else line):
                problems.append(f"instrumentation adds a line without a lab name: {where}")
                continue
            if _after_statement(code).strip():
                problems.append(f"instrumentation adds a second statement on one line: {where}")
                continue
            open_call = max(_balance(code), 0)
        if function is not None:
            problems.append(f"instrumentation leaves the definition of {function} open: {f.path}")
    return problems


def _check_wrapper(name: str, body: list, path: str) -> list:
    pinned, log = WRAPPERS[name]
    shapes = [f"wrapper {name} in {path} does more than call: {line.strip()}" for line in body
              if not WRAPPER_LINE.fullmatch(line)]
    if shapes:
        return shapes
    calls = _calls(line for line in body if line.strip() != "{")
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


def check_hooks(text: str, hooks=None, aliases=None) -> list:
    """Each log hook of HOOKS (default: the table) in its function, and no log call outside the table.

    ALIASES maps a function's name in TEXT to the name the table uses.
    """
    hooks = HOOKS if hooks is None else hooks
    aliases = aliases or {}
    spans = [(aliases.get(name, name), first, last) for name, first, last in functions(text)]
    problems = []

    def enclosing(number):
        inside = [name for name, first, last in spans if first <= number <= last]
        return inside[-1] if inside else None

    lines = text.split("\n")
    wanted = {}
    for function, fragment in hooks:
        wanted.setdefault(fragment, []).append(function)
    for fragment, owners in wanted.items():
        found = [i + 1 for i, line in enumerate(lines) if fragment in line]
        if len(found) != len(owners):
            problems.append(f"hook {fragment!r} found {len(found)} times, expected {len(owners)}")
        elif sorted(map(str, map(enclosing, found))) != sorted(owners):
            sites = ", ".join(map(str, map(enclosing, found)))
            problems.append(f"hook {fragment!r} sits in {sites}, not {', '.join(owners)}")
    for i, code in enumerate(_blank_code(text).split("\n")):
        line = lines[i]
        if LOG_CALL.search(code) and not any(fragment in line for _, fragment in hooks):
            problems.append(f"log call outside the hook table at line {i + 1}: {line.strip()}")
    return problems


def check_patches(port=None, instrumentation=None) -> list:
    port = read_patch(port or PORT_PATCH)
    instrumentation = read_patch(instrumentation or INSTRUMENTATION_PATCH)
    return (check_port(port, complete=True) + check_lab_comments(port) + check_context(port) +
            check_removals(instrumentation) + check_additions(instrumentation) + check_context(instrumentation))


def _run_patch(private: Path, patch, backups_ok: bool = False) -> None:
    """Run patch in PRIVATE, which afterwards may hold only the two files (and, with BACKUPS_OK, backups)."""
    run = subprocess.run(
        ("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-d", str(private), "-i", str(Path(patch).resolve())),
        capture_output=True, text=True, timeout=60)
    allowed = set(FILES) | ({name + ".orig" for name in FILES} if backups_ok else set())
    stray = sorted(p.name for p in private.iterdir() if p.name not in allowed or p.is_symlink() or not p.is_file())
    missing = sorted(name for name in FILES if not (private / name).is_file())
    if run.returncode or stray or missing:
        raise LabError(f"{Path(patch).name} did not apply exactly (status {run.returncode}, left {stray}, "
                       f"missing {missing}):\n{run.stdout}{run.stderr}")
    if backups_ok:
        for name in FILES:
            (private / (name + ".orig")).unlink(missing_ok=True)


def _produce(pinned, out, step) -> None:
    """Copy the two pristine files from PINNED into a private directory created in OUT, call STEP on it, then
    install the two files into OUT. patch only ever runs in the private directory, which is removed on every
    exit, so a refusal leaves OUT as it was; PINNED is never written."""
    src = Path(pinned).resolve() / DRIVER_DIR
    out = Path(out).resolve()
    if not out.is_dir():
        raise LabError(f"output directory {out} does not exist")
    for name in FILES:
        for suffix in ("", ".orig", ".rej"):
            if (out / (name + suffix)).exists():
                raise LabError(f"{out / (name + suffix)} already exists")
    private = Path(tempfile.mkdtemp(prefix=".lab-cio2-", dir=out))
    installed = []
    try:
        for name in FILES:
            data = (src / name).read_bytes()
            with open(private / name, "xb") as target:
                target.write(data)
        step(private)
        for name in FILES:
            data = (private / name).read_bytes()
            with open(out / name, "xb") as target:
                installed.append(name)
                target.write(data)
    except BaseException:
        for name in installed:
            (out / name).unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(private)


def apply(pinned, out, patches, backups_ok: bool = False) -> None:
    """Copy the two pristine files from PINNED into OUT and apply PATCHES in order; never write PINNED.

    Every patch is read and parsed first, so a malformed one is refused before anything is written or run.
    """
    for patch in patches:
        parse_patch(read_patch(patch))

    def step(private):
        for patch in patches:
            _run_patch(private, patch, backups_ok)
    _produce(pinned, out, step)


def materialize(pinned, out, port=None, instrumentation=None) -> None:
    """Port, prove the boundary on the produced files, instrument, and require every hook in its function.

    Any refusal leaves OUT as it was: nothing is installed into it before every check has passed.
    """
    port = port or PORT_PATCH
    instrumentation = instrumentation or INSTRUMENTATION_PATCH
    for patch in (port, instrumentation):
        parse_patch(read_patch(patch))
    source = Path(pinned) / DRIVER_DIR
    pristine = {name: read_source(source / name) for name in FILES}

    def step(private):
        _run_patch(private, port)
        problems = check_ported(pristine, {name: read_source(private / name) for name in FILES}, complete=True)
        if problems:
            raise LabError("\n".join(problems))
        _run_patch(private, instrumentation)
        problems = check_hooks(read_source(private / "ipu3-cio2.c"))
        if problems:
            raise LabError("\n".join(problems))
    _produce(pinned, out, step)


def check_pristine(pinned, work, instrumentation=None, hooks=None) -> None:
    """Apply only the instrumentation to the pristine files, and require every hook in its function there.

    Its context is what the port leaves alone. The instrumentation is cut against the ported files, so on
    the pristine ones its hunks land at an offset and patch keeps a backup; that backup is expected here and
    removed. The hooks (HOOKS unless given) are located as check_hooks locates them in the materialized file,
    with the pristine names of PRISTINE_NAMES read as the port's; a refusal leaves WORK empty.
    """
    work = Path(work)
    if work.exists() and (not work.is_dir() or any(work.iterdir())):
        raise LabError(f"{work} is not a new empty directory")
    instrumentation = instrumentation or INSTRUMENTATION_PATCH
    parse_patch(read_patch(instrumentation))
    work.mkdir(exist_ok=True)

    def step(private):
        _run_patch(private, instrumentation, backups_ok=True)
        problems = check_hooks(read_source(private / "ipu3-cio2.c"), hooks, aliases=PRISTINE_NAMES)
        if problems:
            raise LabError("\n".join(problems))
    _produce(pinned, work, step)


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

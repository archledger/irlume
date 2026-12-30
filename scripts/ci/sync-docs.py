#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Refresh or check the code-backed documentation; no hardware or network."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
CLI = Path("crates/irlume-cli/src")
COMMANDS = Path("docs/reference/COMMANDS.md")
API = Path("docs/reference/MACHINE-API.md")
INTEGRATION = Path("docs/reference/INTEGRATION.md")
SCHEMAS = Path("docs/reference/SCHEMAS.md")
CLI_MARKERS = ("<!-- cli-help:start -->", "<!-- cli-help:end -->")
HISTORICAL_DOCS = (
    "docs/architecture/adr/", "docs/cross-distro/", "docs/pad-results/",
    "docs/recognition-results/", "docs/research/",
    "docs/superpowers/", "docs/validation/",
)
ENV = re.compile(r"\bIRLUME_[A-Z][A-Z0-9_]*\b")
RETIRED_GESTURE_NAMES = {
    "IRLUME_CREDENTIAL_RELEASE_CHALLENGE", "IRLUME_POLKIT_GESTURE",
    "IRLUME_CONSENT_GESTURE", "IRLUME_CONSENT_MAX_FRAMES", "IRLUME_DUMP_POSE_SERIES",
    "IRLUME_NOD_PITCH_MIN", "IRLUME_SHAKE_",
}
ENV_SOURCE_DIRS = ("crates", "scripts", "packaging", "kcm", "nix", ".github/workflows", "flake.nix")
CODE_SUFFIXES = {".rs", ".py", ".sh", ".nix", ".c", ".cpp", ".h", ".hpp", ".qml",
                 ".service", ".socket", ".conf", ".spec", ".install", ".yml", ".yaml"}
CODE_FILENAMES = {"PKGBUILD", "postinst", "rules"}
RUST_TOKEN = re.compile(
    r'(?P<line>//[^\n]*)|(?P<block>/\*)|'
    r'(?P<raw>(?:b|c)?r(?P<hashes>\#*)".*?"(?P=hashes))|'
    r'''(?P<char>'(?:\\.|[^'\\\n])')|(?P<string>"(?:\\.|[^"\\])*")''',
    re.DOTALL,
)
OPTION = re.compile(r'"(--[a-zA-Z0-9][\w-]*(?:=[\w-]*)?|-[a-zA-Z])"')
DOC_OPTION = re.compile(r"(?<![\w-])(-{1,2}[a-zA-Z0-9][\w-]*)")
OPTION_INPUTS = tuple(re.compile(pattern, re.M) for pattern in (
    r'\bflag(?:_present)?\s*\(\s*[^,\n]+,\s*"(-{1,2}[a-zA-Z0-9][\w-]*)(?:=[\w-]*)?"',
    r'\b(?:a|arg|args\[[^]]+\]|token|flag|value|option)\s*(?:==|!=)\s*"(-{1,2}[a-zA-Z0-9][\w-]*)(?:=[\w-]*)?"',
    r'\b(?:strip_prefix|starts_with)\("(-{1,2}[a-zA-Z0-9][\w-]*)(?:=[\w-]*)?"',
    r'^[ \t]*(?:Some\(\s*)?"(-{1,2}[a-zA-Z0-9][\w-]*)(?:=[\w-]*)?"[^;\n]{0,80}=>',
))
TOP_FUNCTION = re.compile(r"^(?:pub(?:\([^)]+\))? )?(?:const )?fn (\w+)", re.M)
DISPATCH = re.compile(r'^[ \t]*((?:\(Some|Some)\("[-\w]+"[^\n]*)', re.MULTILINE)
TRACE_SUBCOMMAND = re.compile(r'^[ \t]*Some\("([a-z][a-z0-9-]*)"\).*=> run_', re.M)
TEST_MODULE = re.compile(r"^#\[cfg\(test\)\]\s*(?:#\[[^\n]+\]\s*)*mod \w+\s*\{", re.M)
HEX_OID = re.compile(r"[0-9a-f]{40}")
RUST_ENV_READ = re.compile(
    r'\b(?:var|var_os|option_env!|env!|[a-z_]*(?:env_[a-z_]+|[a-z_]+_env))\s*\(\s*'
    r'(?:"(IRLUME_[A-Z0-9_]+)"|([A-Z][A-Z0-9_]+)\b)'
)
RUST_ENV_CONST = re.compile(
    r'''\bconst ([A-Z][A-Z0-9_]+)\s*:\s*&(?:'static\s+)?str\s*=\s*"(IRLUME_[A-Z0-9_]+)"'''
)
SCRIPT_ENV_USE = tuple(re.compile(pattern) for pattern in (
    r"\$\{?(IRLUME_[A-Z0-9_]+)\b",
    r"\b(IRLUME_[A-Z0-9_]+)\s*[=:]",
    r'''\b(?:environ(?:\.get)?|getenv)\s*[\[(]\s*['"](IRLUME_[A-Z0-9_]+)['"]''',
))

# These handlers are not covered by the public synopsis. Their names are
# pinned here so a newly added public parser does not inherit the exception.
DEV_TOOLS_FUNCTIONS = {
    "calcapture", "capture", "engine", "enrolldev", "eval", "farbench", "genuine",
    "irbench", "liveness_probe", "normprobe", "selftest_align", "verify",
}
PRIVATE_OPTIONS = {
    # Preview is explicitly refused, not part of the accepted argument list.
    ("machine.rs", "valid_auth_test_args", "--preview"),
    ("enroll_cmd.rs", "set_cameras_request", "--expected-camera"),
    ("pamwire/lightdm_view.rs", "run", "--permit-module"),
    ("pamwire/lightdm_view.rs", "run", "--session-module"),
}
SCOPED_HANDLERS = {
    ("bitwarden.rs", "run"): "bitwarden",
    ("camera_diagnostics.rs", "parse_args"): "camera diagnostics",
    ("commands.rs", "parse_update_args"): "update",
    ("commands.rs", "update"): "update",
    ("fingerprint.rs", "enable"): "fingerprint",
    ("fingerprint.rs", "reset"): "fingerprint reset",
    ("logs.rs", "build_view_argv"): "logs",
    ("logs.rs", "failure_hint"): "logs",
    ("machine.rs", "login_rollback"): "login rollback",
    ("machine.rs", "support_report"): "support-report",
    ("machine.rs", "valid_auth_test_args"): "auth test",
    ("machine.rs", "valid_login_apply_args"): "login apply",
    ("machine.rs", "valid_login_plan_args"): "login plan",
    ("machine.rs", "valid_profiles_list_args"): "profiles list",
    ("machine.rs", "valid_status_args"): "status",
    ("machine.rs", "valid_transaction_args"): "login rollback",
    ("enroll_cmd.rs", "camera_tune"): "camera-tune",
    ("doctor/mod.rs", "doctor_wants_check"): "doctor",
    ("enroll_cmd.rs", "enroll"): "enroll",
    ("enroll_cmd.rs", "enrollment_camera_choice_flag"): "enroll",
    ("enroll_cmd.rs", "enrollment_split_camera_choice_flag"): "enroll",
    ("enroll_cmd.rs", "ir_setup"): "ir-setup",
    ("enroll_cmd.rs", "parse_enroll_improve_args"): "enroll",
    ("enroll_cmd.rs", "parse_ir_setup_args"): "ir-setup",
    ("enroll_cmd.rs", "profiles"): "profiles",
    ("enroll_cmd.rs", "scans_flag"): "enroll",
    ("retry.rs", "valid_arguments"): "retry",
    ("sensor_policy.rs", "run"): "auth sensor preflight",
    ("split.rs", "split_request"): "split",
    ("support_report.rs", "parse_human_args"): "support-report",
    ("trace.rs", "parse_analyze_args"): "trace analyze",
    ("trace.rs", "parse_explain_args"): "trace explain",
    ("trace.rs", "parse_record_args"): "trace",
    ("trace.rs", "parse_summary_args"): "trace summary",
    ("trace.rs", "run"): "trace",
    ("tui/launch.rs", "parse_launch"): "tui",
    ("uninstall.rs", "run"): "uninstall",
}


def stable_digest(data):
    encoded = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def rust_without_comments(text, *, mask_literals=False):
    parts = []
    cursor = 0
    while token := RUST_TOKEN.search(text, cursor):
        parts.append(text[cursor:token.start()])
        cursor = token.end()
        if token.lastgroup == "block":
            depth = 1
            while depth:
                delimiter = re.search(r"/\*|\*/", text[cursor:])
                if delimiter is None:
                    raise ValueError("unterminated Rust block comment")
                depth += 1 if delimiter[0] == "/*" else -1
                cursor += delimiter.end()
        segment = text[token.start():cursor]
        if mask_literals or token.lastgroup in {"block", "line"}:
            segment = re.sub(r"[^\n]", " ", segment)
        parts.append(segment)
    parts.append(text[cursor:])
    return "".join(parts)


def rust_production(text):
    structure = rust_without_comments(text, mask_literals=True)
    for test in reversed(list(TEST_MODULE.finditer(structure))):
        depth = 1
        for brace in re.finditer(r"[{}]", structure[test.end():]):
            depth += 1 if brace[0] == "{" else -1
            if depth == 0:
                end = test.end() + brace.end()
                text = text[:test.start()] + text[end:]
                break
        else:
            raise ValueError("unterminated Rust test module")
    return rust_without_comments(text)


def cli_signature(sources):
    """A conservative inventory: track parsed literals even outside terminal help."""
    inventory = {}
    for name, source in sorted(sources.items()):
        code = rust_production(source)
        options = []
        function = "<module>"
        for line in code.splitlines():
            # Function names distinguish an option moving between handlers.
            if match := TOP_FUNCTION.match(line):
                function = match[1]
            for token in RUST_TOKEN.finditer(line):
                if token.lastgroup == "string" and (match := OPTION.fullmatch(token[0])):
                    options.append((function, match[1]))
        if options:
            inventory[name] = options
        if dispatch := DISPATCH.findall(code):
            inventory[f"{name}: dispatch"] = [s.strip() for s in dispatch]
    return stable_digest(inventory)


def cli_doc_problems(sources, authored):
    """Require visible documentation for option reads and explicit trace verbs."""
    documented = set(DOC_OPTION.findall(authored))
    by_command = {}
    for command in set(SCOPED_HANDLERS.values()):
        start = rf"{re.escape(command)}(?=[\s`])"
        invocations = re.findall(rf"`(?:sudo )?irlume {start}([^`\n]*)`", authored)
        invocations += re.findall(rf"(?m)^[ \t]*(?:sudo )?irlume {start}([^\n]*)", authored)
        synopsis = re.findall(rf"(?m)^  {start}([^\n]*(?:\n {{4,}}[^\n]*)*)", authored)
        by_command[command] = set(DOC_OPTION.findall("\n".join(invocations + synopsis)))
    missing = set()
    for name, source in sources.items():
        code = rust_production(source)
        functions = list(TOP_FUNCTION.finditer(code))
        for pattern in OPTION_INPUTS:
            for match in pattern.finditer(code):
                spelling = match[1]
                function = next((fn[1] for fn in reversed(functions)
                                 if fn.start() < match.start()), "")
                if (name, function, spelling) in PRIVATE_OPTIONS:
                    continue
                scope = SCOPED_HANDLERS.get((name, function))
                if scope:
                    if spelling not in by_command[scope]:
                        missing.add(f"irlume {scope} {spelling}")
                    continue
                if spelling in documented:
                    continue
                if ((name == "dev_tools.rs" and function in DEV_TOOLS_FUNCTIONS)
                        or (name == "pad.rs" and function in {"padcapture", "padreport"})):
                    continue
                missing.add(spelling)
        if name == "trace.rs":
            for verb in TRACE_SUBCOMMAND.findall(code):
                if not re.search(rf"\btrace\s+(?:\[{re.escape(verb)}\]|{re.escape(verb)}\b)", authored):
                    missing.add(f"irlume trace {verb}")
    return sorted(missing)


def replace_region(original, markers, body):
    start, end = markers
    if original.count(start) != 1 or original.count(end) != 1:
        raise ValueError(f"expected exactly one of each marker: {start}, {end}")
    before, remainder = original.split(start + "\n", 1)
    _, after = remainder.split(end, 1)
    return f"{before}{start}\n{body}{end}{after}"


def read(path):
    return path.read_text(encoding="utf-8")


def property_table(record):
    yield "| Field | Unconditionally required | Schema |"
    yield "|---|---|---|"
    for name, field in sorted(record["properties"].items()):
        if "enum" in field:
            shape = ", ".join(f"`{json.dumps(value)}`" for value in field["enum"])
        elif "const" in field:
            shape = f"`{json.dumps(field['const'])}`"
        else:
            shape = f"`{field.get('type', field.get('$ref', 'see schema'))}`"
            if field.get("items", {}).get("$ref"):
                shape += f" of `{field['items']['$ref']}`"
        required = "yes" if name in record.get("required", ()) else "no"
        yield f"| `{name}` | {required} | {shape} |"


def schema_reference(api, nightly):
    lines = [
        "# JSON Schema reference",
        "",
        "<!-- Generated by scripts/ci/sync-docs.py. Edit the schemas, then regenerate. -->",
        "",
        "See [Machine API](MACHINE-API.md) for compatibility rules, examples, and",
        "the current doctor check ID registry.",
        "",
        "## Machine API envelope",
        "",
        "[machine-api-v1.schema.json](../../schemas/machine-api-v1.schema.json)",
        f"<!-- canonical JSON sha256: {stable_digest(api)} -->",
        "",
        *property_table(api),
    ]
    for rule in api.get("allOf", ()):
        if rule.get("if", {}).get("properties") != {"ok": {"const": True}}:
            continue
        lines.extend(["", "| Envelope state | Required | Forbidden |", "|---|---|---|"])
        for key, condition in (("then", "`ok: true`"), ("else", "`ok: false`")):
            branch = rule[key]
            required = ", ".join(f"`{name}`" for name in branch.get("required", ())) or "none"
            forbidden = ", ".join(f"`{name}`" for name in branch.get("not", {}).get("required", ())) or "none"
            lines.append(f"| {condition} | {required} | {forbidden} |")
    lines.extend(["", "### Command-specific success payloads", "",
                  "| Response command | Schema definition for `data` |", "|---|---|"])
    for rule in api.get("allOf", ()):
        condition = rule.get("if", {}).get("properties", {})
        command = condition.get("command", {}).get("const")
        payload = rule.get("then", {}).get("properties", {}).get("data", {}).get("$ref")
        if command and payload:
            lines.append(f"| `{command}` | `{payload}` |")
    for key, title in (("doctorData", "Doctor payload"), ("doctorCheck", "Doctor check")):
        lines.extend(["", f"## {title}", "", *property_table(api["$defs"][key])])
    lines.extend([
        "",
        "## Nightly candidate record",
        "",
        "[nightly-candidate-v1.schema.json](../../schemas/nightly-candidate-v1.schema.json)",
        f"<!-- canonical JSON sha256: {stable_digest(nightly)} -->",
        "",
        *property_table(nightly),
        "",
    ])
    return "\n".join(lines)


def environment_names(filename, text):
    if filename.endswith(".rs"):
        return {name for name, _ in RUST_ENV_READ.findall(rust_production(text)) if name}
    text = re.sub(r"(?m)(?:^|[ \t]+)(?:#|//).*$", "", text)
    return {name for pattern in SCRIPT_ENV_USE for name in pattern.findall(text)}


def rust_test_source(path):
    return any(part in {"tests", "testenv"} or part.startswith("test_") or part.endswith("_tests")
               for part in path.with_suffix("").parts)


def known_environment(root):
    result = subprocess.check_output(["git", "ls-files", "-z", "--", *ENV_SOURCE_DIRS], cwd=root)
    names = set()
    consts = {}
    reads = set()
    for filename in filter(None, result.decode("utf-8", errors="surrogateescape").split("\0")):
        if filename in ("scripts/ci/sync-docs.py", "scripts/ci/test-sync-docs.py"):
            continue
        path = root / filename
        if path.suffix in CODE_SUFFIXES or path.name in CODE_FILENAMES:
            if path.suffix == ".rs":
                if rust_test_source(Path(filename)):
                    continue
                code = rust_production(read(path))
                for name, spelling in RUST_ENV_CONST.findall(code):
                    consts.setdefault(name, set()).add(spelling)
                for spelling, name in RUST_ENV_READ.findall(code):
                    if spelling:
                        names.add(spelling)
                    if name:
                        reads.add(name)
            else:
                names.update(environment_names(filename, read(path)))
    for name in reads:
        names.update(consts.get(name, ()))
    return names


def unknown_environment(root, known):
    """Check current guides; dated records and ADRs describe historical code."""
    problems = []
    paths = [p for p in (root / "README.md", root / "schemas/README.md", root / "packaging/README.md")
             if p.is_file()]
    paths.extend(sorted((root / "docs").rglob("*.md")))
    for path in paths:
        relative = path.relative_to(root).as_posix()
        if relative.startswith(HISTORICAL_DOCS):
            continue
        allowed = known
        if relative == "docs/architecture/HEAD-GESTURE-REMOVAL.md":
            allowed = known | RETIRED_GESTURE_NAMES
        text = re.sub(r"<!--[\s\S]*?-->", lambda m: "\n" * m[0].count("\n"), read(path))
        for number, line in enumerate(text.splitlines(), 1):
            for name in sorted(set(ENV.findall(line)) - allowed):
                problems.append(f"{relative}:{number}: {name}")
    return problems


STYLE_BANNED_TERMS = (
    ("camera mode", re.compile(r"\bcamera\s+modes?\b", re.IGNORECASE)),
    ("dual mode", re.compile(r"\bdual(?:[\s-]+)modes?\b", re.IGNORECASE)),
    ("log dump", re.compile(r"\blog\s+dumps?\b", re.IGNORECASE)),
    ("support bundle", re.compile(r"\bsupport\s+bundles?\b", re.IGNORECASE)),
)
STYLE_BQ_STEP = re.compile(r"^ {0,3}>[ \t]?")
STYLE_LIST_MARKER = re.compile(r"^ {0,3}(?:[-*+]|\d{1,9}[.)])(?:[ \t]+|$)")
STYLE_FENCE_BODY = re.compile(r"^([ \t]*)(`{3,}|~{3,})(.*)$")
STYLE_FENCE_CLOSE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
STYLE_ATX_HEADING = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)")
STYLE_THEMATIC_BREAK = re.compile(r"^ {0,3}(?:(\*[ \t]*){3,}|(-[ \t]*){3,}|(_[ \t]*){3,})$")


def _strip_blockquotes(line, max_depth=None):
    depth = 0
    rest = line
    while max_depth is None or depth < max_depth:
        match = STYLE_BQ_STEP.match(rest)
        if not match:
            break
        depth += 1
        rest = rest[match.end():]
    return depth, rest


def _peel_containers(line):
    """Strip leading blockquote and list markers for fence detection."""
    bq_depth = 0
    list_col = 0
    saw_list = False
    rest = line
    while True:
        bq = STYLE_BQ_STEP.match(rest)
        if bq:
            bq_depth += 1
            rest = rest[bq.end():]
            list_col = 0
            continue
        lst = STYLE_LIST_MARKER.match(rest)
        if lst:
            saw_list = True
            list_col += len(rest[:lst.end()].expandtabs(4))
            rest = rest[lst.end():]
            continue
        return bq_depth, list_col, rest, saw_list


def _mask_inline_code(text):
    """Replace CommonMark inline code spans within one block with a non-matching barrier."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] in ("\\", "`"):
            out.append("  ")
            i += 2
            continue
        if ch == "`":
            end_open = i
            while end_open < n and text[end_open] == "`":
                end_open += 1
            ticks = end_open - i
            j = end_open
            close_start = -1
            while j < n:
                if text[j] == "`":
                    k = j
                    while k < n and text[k] == "`":
                        k += 1
                    if k - j == ticks:
                        close_start = j
                        break
                    j = k
                else:
                    j += 1
            if close_start != -1:
                span_end = close_start + ticks
                out.append("".join("\n" if c == "\n" else "\x00" for c in text[i:span_end]))
                i = span_end
                continue
            out.append(text[i:end_open])
            i = end_open
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scan_prose_block(relative, block, file_hits):
    if not block:
        return
    masked = _mask_inline_code("\n".join(text for _, text in block))
    for label, pattern in STYLE_BANNED_TERMS:
        for hit in pattern.finditer(masked):
            number = block[masked.count("\n", 0, hit.start())][0]
            file_hits.add((number, 1, f"{relative}:{number}: banned term '{label}'"))


def docs_style_problems(root):
    """Flag em dashes and banned terms in curated user, reference, security, and community docs."""
    candidates = [p for p in (root / "README.md", root / "docs/README.md") if p.is_file()]
    for folder in ("docs/user", "docs/reference", "docs/security"):
        base = root / folder
        if base.is_dir():
            candidates.extend(base.rglob("*.md"))
    gh_dir = root / ".github"
    if gh_dir.is_dir():
        candidates.extend(gh_dir.glob("*.md"))
    paths = sorted(set(candidates), key=lambda p: p.relative_to(root).as_posix())

    problems = []
    for path in paths:
        relative = path.relative_to(root).as_posix()
        fence = None
        block = []
        block_bq = None
        file_hits = set()
        for number, line in enumerate(read(path).splitlines(), 1):
            if fence is not None:
                f_char, f_len, f_bq, f_indent = fence
                got_bq, after_bq = _strip_blockquotes(line, f_bq)
                if got_bq < f_bq:
                    fence = None
                else:
                    expanded = after_bq.expandtabs(4)
                    if not expanded.strip():
                        continue
                    lead = len(expanded) - len(expanded.lstrip(" "))
                    if lead < f_indent:
                        fence = None
                    else:
                        close_match = STYLE_FENCE_CLOSE.match(expanded[f_indent:])
                        if close_match and close_match[1][0] == f_char and len(close_match[1]) >= f_len:
                            fence = None
                        continue

            bq_depth, list_col, after_c, saw_list = _peel_containers(line)
            fence_open = STYLE_FENCE_BODY.match(after_c)
            if fence_open:
                lead_spaces = len(fence_open[1].expandtabs(4))
                marker, rest = fence_open[2], fence_open[3]
                if marker[0] != "`" or "`" not in rest:
                    _scan_prose_block(relative, block, file_hits)
                    block = []
                    block_bq = None
                    min_indent = list_col if saw_list else (lead_spaces if lead_spaces >= 4 else 0)
                    fence = (marker[0], len(marker), bq_depth, min_indent)
                    continue

            if "\u2014" in line:
                file_hits.add((number, 0, f"{relative}:{number}: Unicode em dash U+2014"))

            line_bq, bq_rest = _strip_blockquotes(line)
            if not bq_rest.strip() or STYLE_THEMATIC_BREAK.match(bq_rest):
                _scan_prose_block(relative, block, file_hits)
                block = []
                block_bq = None
                continue
            if STYLE_ATX_HEADING.match(bq_rest) or bq_rest.lstrip(" ").startswith("|"):
                _scan_prose_block(relative, block, file_hits)
                block = []
                block_bq = None
                _scan_prose_block(relative, [(number, bq_rest)], file_hits)
                continue
            if STYLE_LIST_MARKER.match(bq_rest) or (block and line_bq != block_bq):
                _scan_prose_block(relative, block, file_hits)
                block = []
            block.append((number, bq_rest))
            block_bq = line_bq

        _scan_prose_block(relative, block, file_hits)
        problems.extend(msg for _, _, msg in sorted(file_hits))
    return problems


def updates(root):
    commands = root / COMMANDS
    source = root / CLI
    help_text = read(source / "cli-help.txt").rstrip("\n")
    parser_files = {p.relative_to(source).as_posix(): read(p) for p in source.rglob("*.rs")
                    if not p.name.endswith("_tests.rs")}
    original = read(commands)
    authored = replace_region(original, CLI_MARKERS, "")
    authored += "\n" + help_text + "\n" + read(root / API) + "\n" + read(root / "docs/reference/TUI.md")
    if missing := cli_doc_problems(parser_files, authored):
        raise ValueError("CLI parser spellings missing from help or reference: " + ", ".join(missing))
    body = (
        f"<!-- parser option inventory sha256: {cli_signature(parser_files)} -->\n\n"
        "```text\n" + help_text + "\n```\n\n"
    )
    machine = json.loads(read(root / "schemas/machine-api-v1.schema.json"))
    nightly = json.loads(read(root / "schemas/nightly-candidate-v1.schema.json"))
    return {
        commands: replace_region(original, CLI_MARKERS, body),
        root / SCHEMAS: schema_reference(machine, nightly),
    }


def integration_sandbox_problems(root):
    """Ensure INTEGRATION.md documents fixed production paths beside the sandbox recipe."""
    path = root / INTEGRATION
    if not path.is_file():
        return [f"{INTEGRATION}: file missing"]
    text = read(path)
    match = re.search(
        r"^## Developing without a camera, a TPM, or a face\s*$([\s\S]*?)(?=^## |\Z)",
        text,
        re.M,
    )
    if not match:
        return [f"{INTEGRATION}: missing 'Developing without a camera, a TPM, or a face' section"]
    section = match.group(1)
    problems = []
    if re.search(r"\bevery\s+privileged\s+path\s+is\s+redirectable\b", section, re.IGNORECASE):
        problems.append(
            f"{INTEGRATION}: sandbox section must not claim every privileged path is redirectable"
        )
    required_markers = (
        ("retry_throttle.rs", "fixed retry accounting exception (retry_throttle.rs)"),
        ("/var/lib/irlume/retry/", "fixed retry accounting path (/var/lib/irlume/retry/)"),
        ("backend_status.rs", "fixed passive backend status exception (backend_status.rs)"),
        ("/run/irlume-backend-status-v1.sock", "fixed passive backend status path (/run/irlume-backend-status-v1.sock)"),
        ("isolated root", "disposable isolated root guidance"),
        ("VM", "disposable VM guidance"),
    )
    for token, label in required_markers:
        if token not in section:
            problems.append(f"{INTEGRATION}: sandbox section missing {label}")
    return problems


def _close_schema_objects(node, closable=True):
    """Mirror machine-api-conformance.py --strict by closing described objects."""
    conditional_keys = {"if", "then", "else", "not", "contains"}
    if isinstance(node, dict):
        if closable and "properties" in node and "additionalProperties" not in node:
            node["additionalProperties"] = False
        for key, value in node.items():
            _close_schema_objects(value, closable and key not in conditional_keys)
    elif isinstance(node, list):
        for item in node:
            _close_schema_objects(item, closable)


def _check_closed_object(value, schema, label, problems):
    """Pure-stdlib strict structural check against a JSON Schema object definition."""
    expected_type = schema.get("type")
    if isinstance(expected_type, list):
        type_ok = any(_matches_json_type(value, t) for t in expected_type)
    elif isinstance(expected_type, str):
        type_ok = _matches_json_type(value, expected_type)
    else:
        type_ok = True
    if not type_ok:
        problems.append(f"{label}: expected type {expected_type!r}, got {type(value).__name__}")
        return
    if "enum" in schema and value not in schema["enum"]:
        problems.append(f"{label}: value {value!r} not in enum {schema['enum']!r}")
    if isinstance(value, dict) and "properties" in schema:
        props = schema["properties"]
        for req in schema.get("required", ()):
            if req not in value:
                problems.append(f"{label}: missing required property {req!r}")
        for key, item in value.items():
            if key not in props:
                problems.append(f"{label}: unexpected property {key!r}")
            else:
                _check_closed_object(item, props[key], f"{label}.{key}", problems)


def _matches_json_type(value, json_type):
    if json_type == "object":
        return isinstance(value, dict)
    if json_type == "array":
        return isinstance(value, list)
    if json_type == "string":
        return isinstance(value, str)
    if json_type == "boolean":
        return isinstance(value, bool)
    if json_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if json_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if json_type == "null":
        return value is None
    return True


def machine_api_example_problems(root):
    """Validate the published status --json example against machine-api-v1.schema.json."""
    api_path = root / API
    schema_path = root / "schemas/machine-api-v1.schema.json"
    if not api_path.is_file() or not schema_path.is_file():
        return [f"{API}: missing MACHINE-API.md or machine-api-v1.schema.json"]
    api_text = read(api_path)
    section_match = re.search(
        r"^### `irlume status --json \[--user USER\]`\s*$([\s\S]*?)(?=^#{2,3} |\Z)",
        api_text,
        re.M,
    )
    if not section_match:
        return [f"{API}: missing `irlume status --json [--user USER]` section"]
    block_match = re.search(r"```json\s*\n([\s\S]*?)\n```", section_match.group(1))
    if not block_match:
        return [f"{API}: missing json example block for `status --json`"]
    try:
        example_data = json.loads(block_match.group(1))
    except json.JSONDecodeError as error:
        return [f"{API}: invalid JSON in `status --json` example: {error}"]
    schema = json.loads(read(schema_path))
    status_schema = schema.get("$defs", {}).get("statusData")
    if not isinstance(status_schema, dict):
        return ["schemas/machine-api-v1.schema.json: missing $defs.statusData"]
    problems = []
    _check_closed_object(example_data, status_schema, f"{API} status.data", problems)
    envelope = {
        "contract_version": 1,
        "engine_version": "0.21.0",
        "command": "status",
        "ok": True,
        "data": example_data,
    }
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return problems
    strict_schema = copy.deepcopy(schema)
    _close_schema_objects(strict_schema)
    validator = Draft202012Validator(strict_schema)
    for err in sorted(validator.iter_errors(envelope), key=lambda e: list(e.path)):
        where = ".".join(str(part) for part in err.path) or "<root>"
        msg = f"{API} status envelope ({where}): {err.message}"
        if msg not in problems:
            problems.append(msg)
    return problems


def sync(root, check):
    stale = []
    for path, content in updates(root).items():
        if not path.is_file() or path.read_bytes() != content.encode("utf-8"):
            relative = path.relative_to(root)
            if check:
                stale.append(str(relative))
            else:
                path.write_bytes(content.encode("utf-8"))
                print(f"refreshed {relative}")
    generator = [sys.executable, "-B", str(root / "scripts/generate-hardware-matrix.py")]
    if check:
        generator.append("--check")
    hardware = subprocess.run(generator, cwd=root, check=False)
    if stale:
        print("Stale docs: " + ", ".join(stale), file=sys.stderr)
        print("Run python3 -B scripts/ci/sync-docs.py and review the diff.", file=sys.stderr)
    undocumented = unknown_environment(root, known_environment(root))
    for problem in undocumented:
        print(f"Environment variable not found in code: {problem}", file=sys.stderr)
    style = docs_style_problems(root)
    for problem in style:
        print(f"Docs style violation: {problem}", file=sys.stderr)
    sandbox = integration_sandbox_problems(root)
    for problem in sandbox:
        print(f"Integration sandbox guard: {problem}", file=sys.stderr)
    examples = machine_api_example_problems(root)
    for problem in examples:
        print(f"Machine API example validation: {problem}", file=sys.stderr)
    return int(bool(stale or hardware.returncode or undocumented or style or sandbox or examples))


def missing_pr_docs(changes, labels=()):
    if "docs-not-needed" in labels:
        return []
    changed = {path for _, path in changes}
    updated_docs = {path for status, path in changes if status != "D" and path.endswith(".md")}
    if "CHANGELOG.md" in updated_docs:
        return []
    scopes = [
        ("CLI", ("crates/irlume-cli/src/", "crates/irlume-cli/tests/", "crates/irlume-cli/Cargo.toml"),
         ("docs/reference/COMMANDS.md", "docs/reference/TUI.md", "docs/reference/MACHINE-API.md",
          "docs/reference/INTEGRATION.md", "docs/reference/CONFIGURATION.md",
          "docs/reference/PAM-WIRING.md", "docs/reference/RETRY-ACCOUNTING.md",
          "docs/reference/UNINSTALL-RECOVERY.md", "docs/reference/EXPERIMENTAL-MODES.md",
          "docs/reference/TRACING.md", "docs/user/SETUP.md", "docs/user/KEYRING.md",
          "docs/user/SUDO.md", "docs/user/DISABLE.md", "docs/user/DEBUGGING.md",
          "docs/user/DESKTOP-AUTH.md")),
        ("schemas", ("schemas/",), ("docs/reference/SCHEMAS.md", "docs/reference/MACHINE-API.md",
                                   "docs/reference/INTEGRATION.md", "schemas/README.md")),
        ("KCM", ("kcm/",), ("docs/user/KCM.md", "docs/reference/TUI.md")),
        ("packaging", ("packaging/", "nix/", ".packit.yaml", "flake.nix", "flake.lock"),
         ("packaging/README.md", "docs/user/SETUP.md", "docs/user/KEYRING.md", "docs/user/SUDO.md",
          "docs/user/PLATFORMS.md", "docs/user/NIXOS.md", "docs/user/DISABLE.md", "docs/user/KCM.md",
          "docs/reference/CONFIGURATION.md", "docs/reference/PACKAGING.md",
          "docs/reference/PAM-WIRING.md", "docs/reference/UNINSTALL-RECOVERY.md",
          "docs/reference/EXPERIMENTAL-MODES.md", "docs/security/REPRODUCIBILITY.md",
          "docs/architecture/RELEASING.md", "docs/architecture/UPGRADE-VALIDATION.md")),
    ]

    def matches(path, patterns):
        return any(path.startswith(p) if p.endswith("/") else path == p for p in patterns)

    return [
        name for name, sources, docs in scopes
        if any(matches(path, sources) for path in changed)
        and not any(matches(path, docs) for path in updated_docs)
    ]


def pr_changes(root, base, head):
    if not (HEX_OID.fullmatch(base) and HEX_OID.fullmatch(head)):
        raise ValueError("expected GitHub's full base and head commit IDs")
    parents = subprocess.check_output(["git", "rev-list", "--parents", "-1", "HEAD"],
                                      cwd=root, text=True).split()
    if parents[1:] != [base, head]:
        raise ValueError("checkout is not the pull request merge commit for this event")
    diff = subprocess.check_output(
        ["git", "diff", "--name-status", "--no-renames", "-z", base, parents[0], "--"], cwd=root,
    )
    fields = diff.decode("utf-8", errors="surrogateescape").split("\0")
    return list(zip(fields[:-1:2], fields[1:-1:2], strict=True))


def pr_policy(root, event_file):
    pr = json.loads(read(event_file))["pull_request"]
    changes = pr_changes(root, pr["base"]["sha"], pr["head"]["sha"])
    missing = missing_pr_docs(changes, {label["name"] for label in pr["labels"]})
    if not missing:
        print("PR documentation policy: OK")
        return 0
    print("Missing corresponding docs or CHANGELOG.md for: " + ", ".join(missing), file=sys.stderr)
    print("If no documentation applies, a maintainer can add docs-not-needed.", file=sys.stderr)
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="check without writing")
    mode.add_argument("--pr-event", type=Path, help="check the documentation policy for a PR merge checkout")
    args = parser.parse_args()
    try:
        return pr_policy(ROOT, args.pr_event) if args.pr_event else sync(ROOT, args.check)
    except (KeyError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"sync-docs: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

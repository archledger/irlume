#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Verify parity between the Machine API registries and kcm/src/ui/labels.js.

Checks two public Machine API vocabularies offline with Python stdlib only:
- Every doctor check ID registered in docs/reference/MACHINE-API.md is either
  given a non-empty human-readable title in `checkTitles` or explicitly listed
  in `hiddenChecks` in kcm/src/ui/labels.js (with no overlap, no raw-ID
  placeholder titles, and no stale IDs).
- Every camera census class in schemas/machine-api-v1.schema.json has a `case`
  arm in the top-level `switch` of `censusClass` in kcm/src/ui/labels.js (with
  no stale arms and with its `default:` fallback preserved for future
  contract-1 additions).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
MACHINE_API = Path("docs/reference/MACHINE-API.md")
SCHEMA = Path("schemas/machine-api-v1.schema.json")
LABELS = Path("kcm/src/ui/labels.js")

DOCTOR_HEADING_RE = re.compile(r"^###\s+`irlume doctor --json`\s*$")
SECTION_END_RE = re.compile(r"^#{1,3}\s+")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
FENCE_CLOSE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
TABLE_HEADER_RE = re.compile(r"^\|\s*Check\s+id\s*\|\s*Reports\s+on\s*\|\s*$", re.IGNORECASE)
TABLE_SEP_RE = re.compile(r"^\|(?:\s*:?-+:?\s*\|)+\s*$")
CHECK_ID_CELL_RE = re.compile(r"^`([a-z0-9][a-z0-9-]*)`$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

SIMPLE_JS_ESCAPES = {
    "\\": "\\",
    '"': '"',
    "'": "'",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "0": "\0",
}

CONTROL_PAREN_KEYWORDS = frozenset({"if", "while", "for", "with"})
REGEX_PRECEDING_KEYWORDS = frozenset({
    "return",
    "case",
    "throw",
    "in",
    "instanceof",
    "typeof",
    "void",
    "delete",
    "new",
    "do",
    "else",
    "of",
    "yield",
    "await",
})
MULTI_CHAR_PUNCT = (
    ">>>=",
    "===",
    "!==",
    ">>>",
    "<<=",
    ">>=",
    "**=",
    "&&=",
    "||=",
    "??=",
    "...",
    "==",
    "!=",
    "<=",
    ">=",
    "&&",
    "||",
    "??",
    "++",
    "--",
    "<<",
    ">>",
    "**",
    "=>",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "&=",
    "|=",
    "^=",
    "?.",
)


class Token(NamedTuple):
    kind: str
    value: str
    start: int
    end: int


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch in ("_", "$")


def _is_ident_part(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _can_start_regex(
    prev: Token | None,
    prev_was_prop: bool,
    closed_control_paren: bool,
) -> bool:
    """Return True when `/` at this position begins a JS regex literal."""
    if prev is None:
        return True
    if prev.kind == "ident":
        return (not prev_was_prop) and (prev.value in REGEX_PRECEDING_KEYWORDS)
    if prev.kind in ("number", "string", "template", "regex"):
        return False
    if prev.kind == "punct":
        if prev.value in ("]", "++", "--", ".", "?."):
            return False
        if prev.value == ")":
            return closed_control_paren
        return True
    return False


def _scan_string(text: str, start: int) -> int:
    quote = text[start]
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 1
            if i >= n:
                raise ValueError("unterminated JavaScript string literal")
            if text[i] == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue
        if ch in ("\n", "\r"):
            raise ValueError("unterminated JavaScript string literal")
        if ch == quote:
            return i + 1
        i += 1
    raise ValueError("unterminated JavaScript string literal")


def _scan_regex(text: str, start: int) -> int:
    i = start + 1
    n = len(text)
    in_class = False
    while i < n:
        ch = text[i]
        if ch in ("\n", "\r"):
            raise ValueError("unterminated JavaScript regex literal")
        if ch == "\\":
            i += 1
            if i >= n or text[i] in ("\n", "\r"):
                raise ValueError("unterminated JavaScript regex literal")
            i += 1
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "/":
            i += 1
            while i < n and _is_ident_part(text[i]):
                i += 1
            return i
        i += 1
    raise ValueError("unterminated JavaScript regex literal")


def _scan_template(text: str, start: int) -> int:
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("unterminated JavaScript template literal")
            i += 2
            continue
        if ch == "`":
            return i + 1
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            _, i = _scan_tokens(text, i + 2, stop_on_rbrace=True)
            continue
        i += 1
    raise ValueError("unterminated JavaScript template literal")


def _scan_number(text: str, start: int) -> int:
    n = len(text)
    i = start
    is_hex = text[i : i + 2] in ("0x", "0X")
    if is_hex or text[i : i + 2] in ("0b", "0B", "0o", "0O"):
        i += 2
        while i < n and (text[i].isalnum() or text[i] == "_"):
            i += 1
        return i
    while i < n and (text[i].isdigit() or text[i] == "_"):
        i += 1
    if i < n and text[i] == ".":
        i += 1
        while i < n and (text[i].isdigit() or text[i] == "_"):
            i += 1
    if i < n and text[i] in ("e", "E"):
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        while i < n and (text[i].isdigit() or text[i] == "_"):
            i += 1
    if i < n and text[i] == "n":
        i += 1
    return i


def _scan_tokens(
    text: str,
    start: int = 0,
    *,
    stop_on_rbrace: bool = False,
) -> tuple[list[Token], int]:
    """Single-pass JS scanner handling comments, strings, templates, and regexes."""
    tokens: list[Token] = []
    n = len(text)
    i = start
    brace_depth = 0
    paren_stack: list[bool] = []
    prev: Token | None = None
    prev_was_prop = False
    closed_control_paren = False

    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue

        # Comments do not alter regex-vs-division state.
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated JavaScript block comment")
            i = end + 2
            continue

        if ch == "}" and stop_on_rbrace and brace_depth == 0:
            return tokens, i + 1

        if ch in ('"', "'"):
            end = _scan_string(text, i)
            tok = Token("string", text[i:end], i, end)
            tokens.append(tok)
            prev = tok
            prev_was_prop = False
            closed_control_paren = False
            i = end
            continue

        if ch == "`":
            end = _scan_template(text, i)
            tok = Token("template", text[i:end], i, end)
            tokens.append(tok)
            prev = tok
            prev_was_prop = False
            closed_control_paren = False
            i = end
            continue

        if ch == "/" and _can_start_regex(prev, prev_was_prop, closed_control_paren):
            end = _scan_regex(text, i)
            tok = Token("regex", text[i:end], i, end)
            tokens.append(tok)
            prev = tok
            prev_was_prop = False
            closed_control_paren = False
            i = end
            continue

        if _is_ident_start(ch):
            end = i + 1
            while end < n and _is_ident_part(text[end]):
                end += 1
            was_prop = prev is not None and prev.kind == "punct" and prev.value in (".", "?.")
            tok = Token("ident", text[i:end], i, end)
            tokens.append(tok)
            prev = tok
            prev_was_prop = was_prop
            closed_control_paren = False
            i = end
            continue

        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            end = _scan_number(text, i)
            tok = Token("number", text[i:end], i, end)
            tokens.append(tok)
            prev = tok
            prev_was_prop = False
            closed_control_paren = False
            i = end
            continue

        matched_punct = ch
        for punct in MULTI_CHAR_PUNCT:
            if text.startswith(punct, i):
                matched_punct = punct
                break
        end = i + len(matched_punct)
        tok = Token("punct", matched_punct, i, end)
        tokens.append(tok)

        if matched_punct == "{":
            brace_depth += 1
            closed_control_paren = False
        elif matched_punct == "}":
            if brace_depth > 0:
                brace_depth -= 1
            closed_control_paren = False
        elif matched_punct == "(":
            is_control = (
                prev is not None
                and prev.kind == "ident"
                and not prev_was_prop
                and prev.value in CONTROL_PAREN_KEYWORDS
            )
            paren_stack.append(is_control)
            closed_control_paren = False
        elif matched_punct == ")":
            closed_control_paren = paren_stack.pop() if paren_stack else False
        else:
            closed_control_paren = False

        prev = tok
        prev_was_prop = False
        i = end

    if stop_on_rbrace:
        raise ValueError("unterminated JavaScript template expression")
    return tokens, i


def tokenize_js(text: str) -> list[Token]:
    """Tokenize JavaScript source in a single pass."""
    tokens, _ = _scan_tokens(text, 0, stop_on_rbrace=False)
    return tokens


def _extract_balanced_tokens(
    tokens: list[Token],
    open_idx: int,
    open_ch: str,
    close_ch: str,
) -> tuple[list[Token], int]:
    """Return the tokens inside balanced punctuator delimiters and the closing index."""
    if (
        open_idx < 0
        or open_idx >= len(tokens)
        or tokens[open_idx].kind != "punct"
        or tokens[open_idx].value != open_ch
    ):
        raise ValueError(f"expected {open_ch!r} delimiter token")
    depth = 0
    for idx in range(open_idx, len(tokens)):
        tok = tokens[idx]
        if tok.kind == "punct":
            if tok.value == open_ch:
                depth += 1
            elif tok.value == close_ch:
                depth -= 1
                if depth == 0:
                    return tokens[open_idx + 1 : idx], idx
    raise ValueError(f"unterminated {open_ch}...{close_ch} block")


def _decode_js_string(token: str) -> str:
    """Decode a single- or double-quoted JavaScript string literal strictly."""
    if len(token) < 2 or token[0] != token[-1] or token[0] not in ('"', "'"):
        raise ValueError(f"invalid JavaScript string literal: {token!r}")
    inner = token[1:-1]
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            raise ValueError(f"dangling escape in JavaScript string: {token!r}")
        esc = inner[i]
        if esc in SIMPLE_JS_ESCAPES:
            out.append(SIMPLE_JS_ESCAPES[esc])
            i += 1
        elif esc == "\r":
            i += 2 if (i + 1 < n and inner[i + 1] == "\n") else 1
        elif esc == "\n":
            i += 1
        elif esc == "x":
            digits = inner[i + 1 : i + 3]
            if len(digits) != 2 or not HEX_RE.fullmatch(digits):
                raise ValueError(f"invalid hex escape in JavaScript string: {token!r}")
            out.append(chr(int(digits, 16)))
            i += 3
        elif esc == "u":
            if i + 1 < n and inner[i + 1] == "{":
                close = inner.find("}", i + 2)
                if close == -1:
                    raise ValueError(f"unterminated unicode escape in {token!r}")
                digits = inner[i + 2 : close]
                if not digits or not HEX_RE.fullmatch(digits):
                    raise ValueError(f"invalid unicode escape in {token!r}")
                code_point = int(digits, 16)
                if code_point > 0x10FFFF:
                    raise ValueError(f"unicode code point out of range in {token!r}")
                out.append(chr(code_point))
                i = close + 1
            else:
                digits = inner[i + 1 : i + 5]
                if len(digits) != 4 or not HEX_RE.fullmatch(digits):
                    raise ValueError(f"invalid unicode escape in {token!r}")
                out.append(chr(int(digits, 16)))
                i += 5
        else:
            out.append(esc)
            i += 1
    return "".join(out)


def parse_doctor_check_ids(markdown_text: str) -> list[str]:
    """Extract every registered doctor check ID from docs/reference/MACHINE-API.md."""
    lines = markdown_text.splitlines()
    heading_indices: list[int] = []
    fence: tuple[str, int] | None = None
    for idx, line in enumerate(lines):
        if fence is not None:
            close_match = FENCE_CLOSE_RE.match(line)
            if (
                close_match
                and close_match.group(1)[0] == fence[0]
                and len(close_match.group(1)) >= fence[1]
            ):
                fence = None
            continue
        open_match = FENCE_OPEN_RE.match(line)
        if open_match:
            marker, info = open_match.group(1), open_match.group(2)
            if marker[0] != "`" or "`" not in info:
                fence = (marker[0], len(marker))
                continue
        if DOCTOR_HEADING_RE.match(line):
            heading_indices.append(idx)

    if fence is not None:
        raise ValueError("unclosed fenced code block in MACHINE-API.md")
    if len(heading_indices) != 1:
        raise ValueError(
            f"expected exactly one `### `irlume doctor --json`` section, found {len(heading_indices)}"
        )

    section_lines: list[str] = []
    fence = None
    for line in lines[heading_indices[0] + 1 :]:
        if fence is not None:
            close_match = FENCE_CLOSE_RE.match(line)
            if (
                close_match
                and close_match.group(1)[0] == fence[0]
                and len(close_match.group(1)) >= fence[1]
            ):
                fence = None
            section_lines.append("")
            continue
        open_match = FENCE_OPEN_RE.match(line)
        if open_match:
            marker, info = open_match.group(1), open_match.group(2)
            if marker[0] != "`" or "`" not in info:
                fence = (marker[0], len(marker))
                section_lines.append("")
                continue
        if SECTION_END_RE.match(line):
            break
        section_lines.append(line)

    if fence is not None:
        raise ValueError("unclosed fenced code block in doctor section")

    tables: list[list[str]] = []
    idx = 0
    while idx < len(section_lines):
        if TABLE_HEADER_RE.match(section_lines[idx]):
            if idx + 1 >= len(section_lines) or not TABLE_SEP_RE.match(section_lines[idx + 1]):
                raise ValueError("doctor check registry table is missing its separator row")
            idx += 2
            rows: list[str] = []
            while idx < len(section_lines) and section_lines[idx].lstrip().startswith("|"):
                row = section_lines[idx].strip()
                inner = row.removeprefix("|").removesuffix("|")
                cells = [cell.strip() for cell in inner.split("|")]
                if len(cells) < 2:
                    raise ValueError(f"malformed doctor check registry row: {row!r}")
                cell_match = CHECK_ID_CELL_RE.match(cells[0])
                if not cell_match:
                    raise ValueError(
                        f"expected backtick-quoted doctor check ID in first column, got {cells[0]!r}"
                    )
                rows.append(cell_match.group(1))
                idx += 1
            tables.append(rows)
            continue
        idx += 1

    if len(tables) != 1:
        raise ValueError(
            f"expected exactly one `| Check id | Reports on |` table in doctor section, found {len(tables)}"
        )
    ids = tables[0]
    if not ids:
        raise ValueError("doctor check registry table is empty")
    seen: set[str] = set()
    duplicates: list[str] = []
    for check_id in ids:
        if check_id in seen:
            duplicates.append(check_id)
        seen.add(check_id)
    if duplicates:
        raise ValueError(
            "duplicate doctor check IDs in MACHINE-API.md: " + ", ".join(sorted(set(duplicates)))
        )
    return ids


def parse_census_classes_schema(schema_text: str) -> list[str]:
    """Extract every camera census class enum value from machine-api-v1.schema.json."""
    try:
        schema = json.loads(schema_text)
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON in schema: {error}") from error
    try:
        enum_values = schema["$defs"]["censusEntry"]["properties"]["class"]["enum"]
    except (KeyError, TypeError) as error:
        raise ValueError(
            "schema is missing $defs.censusEntry.properties.class.enum"
        ) from error
    if (
        not isinstance(enum_values, list)
        or not enum_values
        or not all(isinstance(v, str) and v for v in enum_values)
    ):
        raise ValueError("$defs.censusEntry.properties.class.enum must be a non-empty list of strings")
    if len(set(enum_values)) != len(enum_values):
        raise ValueError("duplicate values in $defs.censusEntry.properties.class.enum")
    return list(enum_values)


def _parse_check_titles_tokens(tokens: list[Token]) -> dict[str, str]:
    open_indices = [
        idx + 3
        for idx in range(len(tokens) - 3)
        if tokens[idx].kind == "ident"
        and tokens[idx].value in ("var", "let", "const")
        and tokens[idx + 1].kind == "ident"
        and tokens[idx + 1].value == "checkTitles"
        and tokens[idx + 2].kind == "punct"
        and tokens[idx + 2].value == "="
        and tokens[idx + 3].kind == "punct"
        and tokens[idx + 3].value == "{"
    ]
    if len(open_indices) != 1:
        raise ValueError(
            f"expected exactly one `checkTitles` declaration, found {len(open_indices)}"
        )
    body, _ = _extract_balanced_tokens(tokens, open_indices[0], "{", "}")

    titles: dict[str, str] = {}
    pos = 0
    n = len(body)
    while pos < n:
        key_tok = body[pos]
        if key_tok.kind == "string":
            key = _decode_js_string(key_tok.value)
        elif key_tok.kind == "ident":
            key = key_tok.value
        else:
            raise ValueError(f"cannot parse checkTitles key token {key_tok.value!r}")
        pos += 1

        if pos >= n or body[pos].kind != "punct" or body[pos].value != ":":
            raise ValueError(f"expected ':' after checkTitles key {key!r}")
        pos += 1

        if pos >= n or body[pos].kind != "string":
            raise ValueError(f"expected string title for checkTitles key {key!r}")
        value = _decode_js_string(body[pos].value)
        pos += 1

        if key in titles:
            raise ValueError(f"duplicate key in checkTitles: {key!r}")
        titles[key] = value

        if pos < n:
            if body[pos].kind != "punct" or body[pos].value != ",":
                raise ValueError(f"expected ',' after checkTitles entry {key!r}")
            pos += 1

    if not titles:
        raise ValueError("checkTitles is empty")
    return titles


def parse_check_titles(labels_text: str) -> dict[str, str]:
    """Parse the `checkTitles` map from kcm/src/ui/labels.js."""
    return _parse_check_titles_tokens(tokenize_js(labels_text))


def _parse_hidden_checks_tokens(tokens: list[Token]) -> list[str]:
    open_indices = [
        idx + 3
        for idx in range(len(tokens) - 3)
        if tokens[idx].kind == "ident"
        and tokens[idx].value in ("var", "let", "const")
        and tokens[idx + 1].kind == "ident"
        and tokens[idx + 1].value == "hiddenChecks"
        and tokens[idx + 2].kind == "punct"
        and tokens[idx + 2].value == "="
        and tokens[idx + 3].kind == "punct"
        and tokens[idx + 3].value == "["
    ]
    if not open_indices:
        return []
    if len(open_indices) != 1:
        raise ValueError(
            f"expected at most one `hiddenChecks` declaration, found {len(open_indices)}"
        )
    body, _ = _extract_balanced_tokens(tokens, open_indices[0], "[", "]")

    hidden: list[str] = []
    seen: set[str] = set()
    pos = 0
    n = len(body)
    while pos < n:
        item_tok = body[pos]
        if item_tok.kind != "string":
            raise ValueError(f"cannot parse hiddenChecks item token {item_tok.value!r}")
        item = _decode_js_string(item_tok.value)
        if item in seen:
            raise ValueError(f"duplicate entry in hiddenChecks: {item!r}")
        seen.add(item)
        hidden.append(item)
        pos += 1

        if pos < n:
            if body[pos].kind != "punct" or body[pos].value != ",":
                raise ValueError(f"expected ',' after hiddenChecks entry {item!r}")
            pos += 1
    return hidden


def parse_hidden_checks(labels_text: str) -> list[str]:
    """Parse the optional `hiddenChecks` list from kcm/src/ui/labels.js."""
    return _parse_hidden_checks_tokens(tokenize_js(labels_text))


def _parse_census_classes_kcm_tokens(tokens: list[Token]) -> tuple[list[str], bool]:
    fn_indices = [
        idx
        for idx in range(len(tokens) - 2)
        if tokens[idx].kind == "ident"
        and tokens[idx].value == "function"
        and tokens[idx + 1].kind == "ident"
        and tokens[idx + 1].value == "censusClass"
        and tokens[idx + 2].kind == "punct"
        and tokens[idx + 2].value == "("
    ]
    if len(fn_indices) != 1:
        raise ValueError(f"expected exactly one `censusClass` function, found {len(fn_indices)}")

    _, params_end = _extract_balanced_tokens(tokens, fn_indices[0] + 2, "(", ")")
    body_open = params_end + 1
    if (
        body_open >= len(tokens)
        or tokens[body_open].kind != "punct"
        or tokens[body_open].value != "{"
    ):
        raise ValueError("expected '{' after censusClass parameter list")
    fn_body, _ = _extract_balanced_tokens(tokens, body_open, "{", "}")

    # Locate the top-level `switch (...) { ... }` statement inside censusClass.
    switch_bodies: list[list[Token]] = []
    brace_depth = 0
    idx = 0
    while idx < len(fn_body):
        tok = fn_body[idx]
        if tok.kind == "punct" and tok.value == "{":
            brace_depth += 1
            idx += 1
            continue
        if tok.kind == "punct" and tok.value == "}":
            if brace_depth > 0:
                brace_depth -= 1
            idx += 1
            continue
        if brace_depth == 0 and tok.kind == "ident" and tok.value == "switch":
            if (
                idx + 1 >= len(fn_body)
                or fn_body[idx + 1].kind != "punct"
                or fn_body[idx + 1].value != "("
            ):
                raise ValueError("expected '(' after switch in censusClass")
            _, cond_end = _extract_balanced_tokens(fn_body, idx + 1, "(", ")")
            sw_open = cond_end + 1
            if (
                sw_open >= len(fn_body)
                or fn_body[sw_open].kind != "punct"
                or fn_body[sw_open].value != "{"
            ):
                raise ValueError("expected '{' after switch condition in censusClass")
            sw_body, sw_end = _extract_balanced_tokens(fn_body, sw_open, "{", "}")
            switch_bodies.append(sw_body)
            idx = sw_end + 1
            continue
        idx += 1

    if len(switch_bodies) != 1:
        raise ValueError(
            f"expected exactly one top-level `switch` in censusClass, found {len(switch_bodies)}"
        )

    switch_body = switch_bodies[0]
    cases: list[str] = []
    seen: set[str] = set()
    has_default = False
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    idx = 0
    n = len(switch_body)

    while idx < n:
        tok = switch_body[idx]
        if tok.kind == "punct":
            if tok.value == "{":
                brace_depth += 1
            elif tok.value == "}":
                if brace_depth > 0:
                    brace_depth -= 1
            elif tok.value == "(":
                paren_depth += 1
            elif tok.value == ")":
                if paren_depth > 0:
                    paren_depth -= 1
            elif tok.value == "[":
                bracket_depth += 1
            elif tok.value == "]":
                if bracket_depth > 0:
                    bracket_depth -= 1
            idx += 1
            continue

        at_top = brace_depth == 0 and paren_depth == 0 and bracket_depth == 0
        prev_is_dot = (
            idx > 0
            and switch_body[idx - 1].kind == "punct"
            and switch_body[idx - 1].value in (".", "?.")
        )
        if at_top and not prev_is_dot and tok.kind == "ident":
            if tok.value == "case":
                if (
                    idx + 2 >= n
                    or switch_body[idx + 1].kind != "string"
                    or switch_body[idx + 2].kind != "punct"
                    or switch_body[idx + 2].value != ":"
                ):
                    raise ValueError("expected string literal followed by ':' in censusClass case arm")
                value = _decode_js_string(switch_body[idx + 1].value)
                if value in seen:
                    raise ValueError(f"duplicate case in censusClass: {value!r}")
                seen.add(value)
                cases.append(value)
                idx += 3
                continue
            if (
                tok.value == "default"
                and idx + 1 < n
                and switch_body[idx + 1].kind == "punct"
                and switch_body[idx + 1].value == ":"
            ):
                if has_default:
                    raise ValueError("duplicate default clause in censusClass")
                has_default = True
                idx += 2
                continue
        idx += 1

    if not cases:
        raise ValueError("censusClass switch has no string case arms")
    return cases, has_default


def parse_census_classes_kcm(labels_text: str) -> tuple[list[str], bool]:
    """Parse top-level `case` arms and `default:` presence in `censusClass`."""
    return _parse_census_classes_kcm_tokens(tokenize_js(labels_text))


def check_parity(root: Path) -> tuple[list[str], dict[str, int]]:
    """Compare Machine API registries against kcm/src/ui/labels.js."""
    problems: list[str] = []
    stats = {
        "doctor_registered": 0,
        "doctor_titled": 0,
        "doctor_hidden": 0,
        "census_registered": 0,
        "census_handled": 0,
    }

    try:
        api_text = (root / MACHINE_API).read_text(encoding="utf-8")
        schema_text = (root / SCHEMA).read_text(encoding="utf-8")
        labels_text = (root / LABELS).read_text(encoding="utf-8")
    except OSError as error:
        return [f"cannot read input file: {error}"], stats

    doctor_ok = True
    try:
        doctor_ids = parse_doctor_check_ids(api_text)
    except ValueError as error:
        problems.append(f"{MACHINE_API}: {error}")
        doctor_ids = []
        doctor_ok = False

    schema_ok = True
    try:
        schema_classes = parse_census_classes_schema(schema_text)
    except ValueError as error:
        problems.append(f"{SCHEMA}: {error}")
        schema_classes = []
        schema_ok = False

    tokens_ok = True
    try:
        labels_tokens = tokenize_js(labels_text)
    except ValueError as error:
        problems.append(f"{LABELS}: {error}")
        labels_tokens = []
        tokens_ok = False

    titles_ok = False
    check_titles: dict[str, str] = {}
    hidden_ok = False
    hidden_checks: list[str] = []
    census_ok = False
    kcm_classes: list[str] = []
    has_default = False

    if tokens_ok:
        try:
            check_titles = _parse_check_titles_tokens(labels_tokens)
            titles_ok = True
        except ValueError as error:
            problems.append(f"{LABELS}: {error}")

        try:
            hidden_checks = _parse_hidden_checks_tokens(labels_tokens)
            hidden_ok = True
        except ValueError as error:
            problems.append(f"{LABELS}: {error}")

        try:
            kcm_classes, has_default = _parse_census_classes_kcm_tokens(labels_tokens)
            census_ok = True
        except ValueError as error:
            problems.append(f"{LABELS}: {error}")

    stats["doctor_registered"] = len(doctor_ids)
    stats["doctor_titled"] = len(check_titles)
    stats["doctor_hidden"] = len(hidden_checks)
    stats["census_registered"] = len(schema_classes)
    stats["census_handled"] = len(kcm_classes)

    if titles_ok:
        empty_titles = sorted(key for key, value in check_titles.items() if not value.strip())
        if empty_titles:
            problems.append(
                f"{LABELS}: empty checkTitles value(s): {', '.join(empty_titles)}"
            )

        placeholder_titles = sorted(
            key for key, value in check_titles.items() if value.strip() == key
        )
        if placeholder_titles:
            problems.append(
                f"{LABELS}: checkTitles value(s) repeat the raw check ID instead of a "
                f"human-readable title: {', '.join(placeholder_titles)}"
            )

    if titles_ok and hidden_ok:
        overlap = sorted(set(check_titles) & set(hidden_checks))
        if overlap:
            problems.append(
                f"{LABELS}: doctor check ID(s) listed in both checkTitles and hiddenChecks: "
                + ", ".join(overlap)
            )

    if doctor_ok and titles_ok:
        registered_set = set(doctor_ids)
        titled_set = set(check_titles)

        stale_titled = sorted(titled_set - registered_set)
        if stale_titled:
            problems.append(
                f"{LABELS}: checkTitles key(s) not registered in {MACHINE_API}: "
                + ", ".join(stale_titled)
            )

        if hidden_ok:
            hidden_set = set(hidden_checks)
            missing_checks = sorted(registered_set - (titled_set | hidden_set))
            if missing_checks:
                problems.append(
                    f"{LABELS}: missing checkTitles entries for doctor check ID(s) registered in "
                    f"{MACHINE_API}: {', '.join(missing_checks)}. "
                    "Add a human-readable title in checkTitles (or list reserved legacy IDs in hiddenChecks)."
                )

            stale_hidden = sorted(hidden_set - registered_set)
            if stale_hidden:
                problems.append(
                    f"{LABELS}: hiddenChecks entry(ies) not registered in {MACHINE_API}: "
                    + ", ".join(stale_hidden)
                )
    elif doctor_ok and hidden_ok:
        stale_hidden = sorted(set(hidden_checks) - set(doctor_ids))
        if stale_hidden:
            problems.append(
                f"{LABELS}: hiddenChecks entry(ies) not registered in {MACHINE_API}: "
                + ", ".join(stale_hidden)
            )

    if schema_ok and census_ok:
        schema_set = set(schema_classes)
        kcm_set = set(kcm_classes)

        missing_classes = sorted(schema_set - kcm_set)
        if missing_classes:
            problems.append(
                f"{LABELS}: missing censusClass case arm(s) for camera census class(es) in "
                f"{SCHEMA}: {', '.join(missing_classes)}. "
                "Add matching case labels in censusClass()."
            )

        stale_classes = sorted(kcm_set - schema_set)
        if stale_classes:
            problems.append(
                f"{LABELS}: censusClass case arm(s) not present in {SCHEMA}: "
                + ", ".join(stale_classes)
            )

        if not has_default:
            problems.append(
                f"{LABELS}: censusClass() must preserve a default: fallback for unknown future classes"
            )

    return problems, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to this script's checkout).",
    )
    args = parser.parse_args(argv)
    problems, stats = check_parity(args.root.resolve())
    if problems:
        for problem in problems:
            print(f"KCM parity error: {problem}", file=sys.stderr)
        return 1
    print(
        f"KCM parity OK: {stats['doctor_registered']} doctor checks "
        f"({stats['doctor_titled']} titled, {stats['doctor_hidden']} hidden), "
        f"{stats['census_registered']} census classes."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

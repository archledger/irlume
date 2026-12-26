#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Validate and stage the static website (`site/`) for https://irlume.org/.

Checks parity between the multi-page static site under `site/` and the repository:
- Version strings, JSON-LD `softwareVersion`, and release download / install
  commands agree with `Cargo.toml`.
- Every measured host USB ID in `docs/hardware/fleet-evidence.json` appears in
  `site/index.html`, `site/hardware/index.html`, and `site/app.js`.
- Every local asset, stylesheet, script, and internal page link referenced by
  any HTML page or `site/app.js` resolves inside `site/` (reusing
  `docs/assets/irlume-demo.gif` at stage time).
- Every `https://github.com/archledger/irlume/blob/main/...` link points to a
  file that exists in the repository, and no turned-off wiki link appears.
- Strict CSP hygiene verified via HTML/CSS parsing on every HTML page: self-only
  directives (`default-src 'none'`, `style-src 'self'`, `script-src 'self'`,
  `img-src 'self'`, `base-uri 'none'`, `form-action 'none'`), zero external
  script/stylesheet/image/CSS resources, zero executable inline `<script>` or
  `<style>` blocks (only non-executable valid JSON `<script type="application/ld+json">`
  is permitted), zero `style=` / `on*=` attributes, zero `javascript:` / `data:`
  URLs, zero `.style.` mutations in `app.js`, and zero Unicode em dashes (`U+2014`).
- SEO and Cloudflare Pages deployment files (`robots.txt`, `sitemap.xml`,
  `_headers`, canonical URLs, and `404.html`) stay valid and in sync.

With `--build <dir>`, refuses unsafe targets (symlinks, repository root,
ancestors, `site/`, any directory containing `docs/assets/irlume-demo.gif`,
existing files, or any existing non-empty directory), stages the complete
static output (copying `site/` plus `docs/assets/irlume-demo.gif`), and
verifies every referenced asset and internal link is present.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from html.parser import HTMLParser
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import sys
import xml.etree.ElementTree as ET
import zlib

ROOT = Path(__file__).resolve().parents[2]
SHARED_DEMO_GIF = Path("docs/assets/irlume-demo.gif")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
OG_CARD_REL = "assets/og-card.png"
OG_CARD_DIMENSIONS = (1200, 630)
INDEXNOW_KEY = "35b19b2c02cd08fe44ce829af0ef3545"
INDEXNOW_KEY_FILE = f"{INDEXNOW_KEY}.txt"
MAX_META_DESCRIPTION_LEN = 165
REQUIRED_SAME_AS = (
    "https://github.com/archledger/irlume",
    "https://alternativeto.net/software/irlume/about/",
)
REQUIRED_SITE_FILES = (
    "_headers",
    "robots.txt",
    "sitemap.xml",
    "feed.xml",
    ".well-known/security.txt",
    "llms.txt",
    "llms-full.txt",
    INDEXNOW_KEY_FILE,
    "index.html",
    "404.html",
    "docs/index.html",
    "reference/index.html",
    "troubleshooting/index.html",
    "faq/index.html",
    "security/index.html",
    "privacy/index.html",
    "releases/index.html",
    "compare/index.html",
    "hardware/index.html",
    "research/index.html",
    "research/ir-photo-spoofing/index.html",
    "research/telemetry-free-onnxruntime/index.html",
    "research/uvc-ir-emitters/index.html",
    "research/tpm-sealing-and-fde/index.html",
    "guides/tpm-keyring/index.html",
    "guides/fedora/index.html",
    "guides/arch/index.html",
    "guides/ubuntu/index.html",
    "guides/nixos/index.html",
    "guides/desktops/index.html",
    "guides/howdy-migration/index.html",
    "style.css",
    "noscript.css",
    "theme-init.js",
    "app.js",
    "search-index.js",
    "search.js",
    "favicon.ico",
    "favicon.svg",
    OG_CARD_REL,
)
ATOM_NS = {"atom": "http://www.w3.org/2005/Atom"}
SEARCH_URL_RE = re.compile(r"""\burl:\s*["']([^"']+)["']""")
CANONICAL_PREFIX = "https://irlume.org/"
REPO_BLOB_RE = re.compile(
    r"https://github\.com/archledger/irlume/blob/main/([A-Za-z0-9._/\-]+)"
)
LOCAL_ASSET_RE = re.compile(r"""["'](assets/[A-Za-z0-9._\-/]+)(?:[?#][^"']*)?["']""")
CSS_EXTERNAL_RE = re.compile(
    r"""@import\b|url\(\s*["']?\s*(?:https?:|//|data:)""",
    re.IGNORECASE,
)
EXPECTED_CSP_DIRECTIVES = {
    "default-src": "'none'",
    "style-src": "'self'",
    "script-src": "'self'",
    "img-src": "'self'",
    "base-uri": "'none'",
    "form-action": "'none'",
}
EXPECTED_HTTP_CSP_DIRECTIVES = {
    **EXPECTED_CSP_DIRECTIVES,
    "frame-ancestors": "'none'",
}
SITEMAP_NS = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}


def _is_external_or_unsafe_url(value: str) -> bool:
    v = value.strip().lower()
    return v.startswith(("http://", "https://", "//", "data:", "javascript:", "vbscript:"))


def _normalize_local_url(url_part: str) -> str:
    clean = url_part.split("#", 1)[0].split("?", 1)[0].strip()
    return clean


def _resolve_site_rel_path(page_rel: Path, url_part: str) -> tuple[str | None, str | None]:
    """Resolve an HTML href/src against page_rel inside site/.

    Returns `(normalized_posix_rel_path, error_message)`.
    """
    clean = _normalize_local_url(url_part)
    if not clean:
        return page_rel.as_posix(), None
    is_dir_ref = clean.endswith("/") or clean in (".", "..")
    if clean.startswith("/"):
        joined = PurePosixPath(clean.lstrip("/"))
    else:
        base = PurePosixPath(page_rel.parent.as_posix())
        joined = PurePosixPath() if str(base) == "." else base
        joined = joined / PurePosixPath(clean)

    parts: list[str] = []
    for part in joined.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return None, f"escapes site/: {url_part}"
            parts.pop()
        else:
            parts.append(part)

    if is_dir_ref or not parts:
        parts.append("index.html")
    return "/".join(parts), None


def expected_canonical_url(page_rel: Path) -> str | None:
    """Return the canonical https://irlume.org/... URL for an indexable page, or None for 404."""
    posix = page_rel.as_posix()
    if posix == "404.html":
        return None
    if posix == "index.html":
        return CANONICAL_PREFIX
    if posix.endswith("/index.html"):
        return f"{CANONICAL_PREFIX}{posix[:-len('index.html')]}"
    return f"{CANONICAL_PREFIX}{posix}"


class _SiteHtmlAuditor(HTMLParser):
    """Parse an HTML page to enforce strict CSP, JSON-LD safety, and local asset/link rules."""

    def __init__(self, page_label: str = "site/index.html") -> None:
        super().__init__(convert_charrefs=True)
        self.page_label = page_label
        self.errors: list[str] = []
        self.csp_values: list[str] = []
        self.canonical_hrefs: list[str] = []
        self.robots_values: list[str] = []
        self.meta_descriptions: list[str] = []
        self.og_meta: dict[str, list[str]] = {}
        self.twitter_meta: dict[str, list[str]] = {}
        self.local_files: set[str] = set()
        self.internal_links: set[str] = set()
        self.jsonld_docs: list[dict] = []
        self._in_jsonld = False
        self._jsonld_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            val = "" if v is None else v
            if kl == "style":
                self.errors.append(f"{self.page_label} <{tag_l}> contains an inline style= attribute")
            elif kl.startswith("on"):
                self.errors.append(f"{self.page_label} <{tag_l}> contains an inline event handler ({kl}=)")
            if kl in ("href", "src", "action", "formaction") and val.strip().lower().startswith(("javascript:", "vbscript:")):
                self.errors.append(f"{self.page_label} <{tag_l} {kl}=...> uses an unsafe script URL")
            if kl in attr_map:
                self.errors.append(f"{self.page_label} <{tag_l}> contains duplicate attribute {kl!r}")
                continue
            attr_map[kl] = val

        if tag_l == "style":
            self.errors.append(f"{self.page_label} contains an inline <style> block")
        elif tag_l == "script":
            src = attr_map.get("src", "").strip()
            script_type = attr_map.get("type", "").strip().lower()
            if not src:
                if script_type == "application/ld+json":
                    self._in_jsonld = True
                    self._jsonld_chunks = []
                else:
                    self.errors.append(f"{self.page_label} contains an inline <script> block")
            elif _is_external_or_unsafe_url(src):
                self.errors.append(f"{self.page_label} <script src> must be local: {src}")
            else:
                self.local_files.add(src)
        elif tag_l in ("img", "source"):
            for key in ("src", "srcset"):
                val = attr_map.get(key, "").strip()
                if not val:
                    continue
                candidates = val.split(",") if key == "srcset" else [val]
                for candidate in candidates:
                    url_part = candidate.strip().split()[0] if candidate.strip() else ""
                    if not url_part:
                        continue
                    if _is_external_or_unsafe_url(url_part):
                        self.errors.append(f"{self.page_label} <{tag_l} {key}> must be local: {url_part}")
                    else:
                        self.local_files.add(url_part)
        elif tag_l == "link":
            rel_tokens = {tok.lower() for tok in attr_map.get("rel", "").split()}
            href = attr_map.get("href", "").strip()
            link_type = attr_map.get("type", "").strip().lower()
            if "canonical" in rel_tokens and href:
                self.canonical_hrefs.append(href)
            if "alternate" in rel_tokens and link_type == "application/atom+xml":
                if href and _is_external_or_unsafe_url(href):
                    self.errors.append(
                        f'{self.page_label} <link rel="alternate" type="application/atom+xml"> must be local: {href}'
                    )
                elif href:
                    self.local_files.add(href)
            if rel_tokens & {"stylesheet", "icon", "preload", "modulepreload", "manifest"}:
                if href and _is_external_or_unsafe_url(href):
                    self.errors.append(
                        f'{self.page_label} <link rel="{attr_map.get("rel", "")}"> must be local: {href}'
                    )
                elif href:
                    self.local_files.add(href)
        elif tag_l == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.startswith("#") and not _is_external_or_unsafe_url(href):
                if not href.lower().startswith("mailto:"):
                    self.internal_links.add(href)
        elif tag_l == "meta":
            if attr_map.get("http-equiv", "").strip().lower() == "content-security-policy":
                self.csp_values.append(attr_map.get("content", "").strip())
            meta_name = attr_map.get("name", "").strip().lower()
            meta_prop = attr_map.get("property", "").strip().lower()
            meta_content = attr_map.get("content", "").strip()
            if meta_name == "robots":
                self.robots_values.append(meta_content.lower())
            if meta_name == "description":
                self.meta_descriptions.append(meta_content)
            if meta_prop in ("og:site_name", "og:image", "og:image:type", "og:image:width", "og:image:height"):
                self.og_meta.setdefault(meta_prop, []).append(meta_content)
            if meta_name == "twitter:image":
                self.twitter_meta.setdefault(meta_name, []).append(meta_content)

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._jsonld_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_jsonld:
            self._in_jsonld = False
            raw = "".join(self._jsonld_chunks).strip()
            self._jsonld_chunks = []
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                self.errors.append(f"{self.page_label} contains invalid JSON-LD: {exc}")
                return
            if not isinstance(parsed, dict):
                self.errors.append(f"{self.page_label} JSON-LD top-level value must be an object")
                return
            self.jsonld_docs.append(parsed)


def workspace_version(root: Path) -> str:
    cargo = (root / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo)
    if not m:
        raise ValueError("Could not read version from Cargo.toml")
    return m.group(1)


def expected_camera_ids(root: Path) -> list[str]:
    data = json.loads(
        (root / "docs/hardware/fleet-evidence.json").read_text(encoding="utf-8")
    )
    ids: list[str] = []
    for host in data.get("hosts", []):
        usb = host.get("usb") or {}
        vid = usb.get("vid")
        pid = usb.get("pid")
        if vid and pid:
            ids.append(f"{vid}:{pid}".lower())
    return ids


def _parse_csp(policy: str, label: str) -> tuple[dict[str, str], list[str]]:
    parsed: dict[str, str] = {}
    errors: list[str] = []
    for part in policy.split(";"):
        chunk = part.strip()
        if not chunk:
            continue
        tokens = chunk.split()
        name = tokens[0].lower()
        val = " ".join(tokens[1:])
        if name in parsed:
            errors.append(f"{label} CSP contains duplicate directive {name!r}")
            continue
        parsed[name] = val
    return parsed, errors


def _validate_csp_policy(
    policy: str,
    expected: dict[str, str],
    label: str,
) -> list[str]:
    errors: list[str] = []
    if "unsafe-inline" in policy or "unsafe-eval" in policy:
        errors.append(f"{label} CSP must not allow unsafe-inline or unsafe-eval")
    parsed_csp, csp_errors = _parse_csp(policy, label)
    errors.extend(csp_errors)
    for directive, expected_val in expected.items():
        actual_val = parsed_csp.get(directive)
        if actual_val != expected_val:
            errors.append(
                f"{label} CSP directive {directive} must be {expected_val!r} (got {actual_val!r})"
            )
    for directive in sorted(set(parsed_csp) - set(expected)):
        errors.append(
            f"{label} CSP contains unexpected directive {directive!r} "
            f"(only the {len(expected)} declared strict directives are permitted)"
        )
    return errors


def _parse_global_headers(headers_text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    in_global = False
    for raw_line in headers_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            in_global = stripped == "/*"
            continue
        if in_global and ":" in stripped:
            name, val = stripped.split(":", 1)
            headers[name.strip().lower()] = val.strip()
    return headers


def _read_png_dimensions(path: Path) -> tuple[int, int] | None:
    """Validate complete PNG chunk framing (signature, IHDR, CRCs, IDAT, IEND) and return (w, h)."""
    data = path.read_bytes()
    if len(data) < 33 or data[:8] != PNG_SIGNATURE:
        return None
    pos = 8
    dims: tuple[int, int] | None = None
    saw_idat = False
    saw_iend = False
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > len(data):
            return None
        expected_crc = struct.unpack(">I", data[data_end:crc_end])[0]
        actual_crc = zlib.crc32(data[pos + 4 : data_end]) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            return None
        if pos == 8:
            if chunk_type != b"IHDR" or length != 13:
                return None
            width, height = struct.unpack(">II", data[data_start : data_start + 8])
            if width == 0 or height == 0:
                return None
            dims = (width, height)
        elif chunk_type == b"IHDR":
            return None
        elif chunk_type == b"IDAT":
            saw_idat = True
        elif chunk_type == b"IEND":
            if length != 0 or crc_end != len(data):
                return None
            saw_iend = True
            break
        pos = crc_end
    if dims is None or not saw_idat or not saw_iend:
        return None
    return dims


def _is_valid_ico(data: bytes) -> bool:
    if len(data) < 6 or data[:4] != b"\x00\x00\x01\x00":
        return False
    ico_count = struct.unpack("<H", data[4:6])[0]
    dir_end = 6 + 16 * ico_count
    if ico_count < 1 or len(data) < dir_end:
        return False
    for idx in range(ico_count):
        entry = 6 + 16 * idx
        bytes_in_res, image_offset = struct.unpack("<II", data[entry + 8 : entry + 16])
        if bytes_in_res == 0 or image_offset < dir_end or image_offset + bytes_in_res > len(data):
            return False
    return True


def _check_binary_assets(site: Path) -> list[str]:
    errors: list[str] = []
    if not _is_valid_ico((site / "favicon.ico").read_bytes()):
        errors.append("site/favicon.ico is not a valid ICO file")

    og_dims = _read_png_dimensions(site / OG_CARD_REL)
    if og_dims != OG_CARD_DIMENSIONS:
        errors.append(
            f"site/{OG_CARD_REL} must be a valid {OG_CARD_DIMENSIONS[0]}x{OG_CARD_DIMENSIONS[1]} PNG "
            f"(got {og_dims!r})"
        )
    return errors


def _check_headers_file(site: Path) -> list[str]:
    errors: list[str] = []
    headers_text = (site / "_headers").read_text(encoding="utf-8")
    global_headers = _parse_global_headers(headers_text)
    csp = global_headers.get("content-security-policy")
    if not csp:
        errors.append("site/_headers /* block missing Content-Security-Policy")
    else:
        errors.extend(_validate_csp_policy(csp, EXPECTED_HTTP_CSP_DIRECTIVES, "site/_headers"))

    for key, expected in (
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
    ):
        if global_headers.get(key) != expected:
            errors.append(
                f"site/_headers /* block must set {key}: {expected} (got {global_headers.get(key)!r})"
            )
    hsts = global_headers.get("strict-transport-security", "")
    if "max-age=" not in hsts:
        errors.append("site/_headers /* block missing Strict-Transport-Security max-age")
    return errors


def _check_robots_and_sitemap(site: Path, indexable_canonicals: set[str]) -> list[str]:
    errors: list[str] = []
    robots_text = (site / "robots.txt").read_text(encoding="utf-8")
    expected_sitemap = f"Sitemap: {CANONICAL_PREFIX}sitemap.xml"
    has_sitemap = False
    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        name, val = line.split(":", 1)
        name_l = name.strip().lower()
        val_s = val.strip()
        if name_l == "sitemap" and val_s == f"{CANONICAL_PREFIX}sitemap.xml":
            has_sitemap = True
        if name_l == "disallow" and val_s == "/":
            errors.append("site/robots.txt blocks crawling with 'Disallow: /'")
    if not has_sitemap:
        errors.append(f"site/robots.txt missing {expected_sitemap!r}")

    sitemap_text = (site / "sitemap.xml").read_text(encoding="utf-8")
    try:
        tree = ET.fromstring(sitemap_text)
    except ET.ParseError as exc:
        return errors + [f"site/sitemap.xml is not valid XML: {exc}"]

    sitemap_locs = {
        (el.text or "").strip()
        for el in tree.findall("sm:url/sm:loc", SITEMAP_NS)
    }
    if sitemap_locs != indexable_canonicals:
        missing = sorted(indexable_canonicals - sitemap_locs)
        extra = sorted(sitemap_locs - indexable_canonicals)
        if missing:
            errors.append(f"site/sitemap.xml missing canonical URL(s): {', '.join(missing)}")
        if extra:
            errors.append(f"site/sitemap.xml contains unknown URL(s): {', '.join(extra)}")
    return errors


def _check_geo_and_indexnow(
    site: Path,
    root: Path,
    version: str,
    indexable_canonicals: set[str],
) -> list[str]:
    errors: list[str] = []
    tag = f"v{version}"

    llms_text = (site / "llms.txt").read_text(encoding="utf-8")
    llms_full_text = (site / "llms-full.txt").read_text(encoding="utf-8")

    for name, text in (("site/llms.txt", llms_text), ("site/llms-full.txt", llms_full_text)):
        if tag not in text:
            errors.append(f"{name} missing current version ({tag})")
        if "github.com/archledger/irlume/wiki" in text:
            errors.append(f"{name} links to turned-off GitHub Wiki")
        for rel_doc in sorted(set(REPO_BLOB_RE.findall(text))):
            if not (root / rel_doc).exists():
                errors.append(f"{name} links to missing repo path: {rel_doc}")

    if f"{CANONICAL_PREFIX}llms-full.txt" not in llms_text:
        errors.append(f"site/llms.txt missing link to {CANONICAL_PREFIX}llms-full.txt")

    expected_llms_release = f"Current release: {tag} "
    if expected_llms_release not in llms_text:
        errors.append(
            f"site/llms.txt missing expected release declaration ({expected_llms_release.strip()})"
        )

    for url in sorted(indexable_canonicals):
        if url not in llms_text:
            errors.append(f"site/llms.txt missing canonical page URL: {url}")

    for heading in (
        f"# irlume: Complete Technical Reference ({tag})",
        f"## Installation by Linux distribution ({tag})",
    ):
        if heading not in llms_full_text:
            errors.append(f"site/llms-full.txt missing expected versioned heading ({heading})")

    expected_deb_install = f"sudo apt install ./irlume_{version}_amd64.deb"
    expected_script = f"archledger/irlume/{tag}/scripts/install.sh"
    if expected_deb_install not in llms_full_text:
        errors.append(f"site/llms-full.txt missing expected .deb install command ({expected_deb_install})")
    if expected_script not in llms_full_text:
        errors.append(f"site/llms-full.txt missing expected install.sh URL ({expected_script})")

    key_content = (site / INDEXNOW_KEY_FILE).read_text(encoding="utf-8").strip()
    if key_content != INDEXNOW_KEY or not re.fullmatch(r"[0-9a-f]{32}", INDEXNOW_KEY):
        errors.append(
            f"site/{INDEXNOW_KEY_FILE} must contain its exact 32-char lowercase hex key "
            f"(expected {INDEXNOW_KEY!r}, got {key_content!r})"
        )
    return errors


def _check_feed_security_and_search(
    site: Path,
    version: str,
    indexable_canonicals: set[str],
) -> list[str]:
    errors: list[str] = []
    tag = f"v{version}"

    # Atom feed validation
    feed_text = (site / "feed.xml").read_text(encoding="utf-8")
    try:
        feed_tree = ET.fromstring(feed_text)
    except ET.ParseError as exc:
        errors.append(f"site/feed.xml is not valid XML: {exc}")
    else:
        if feed_tree.tag != "{http://www.w3.org/2005/Atom}feed":
            errors.append("site/feed.xml root element must be Atom <feed>")
        entries = feed_tree.findall("atom:entry", ATOM_NS)
        if not entries:
            errors.append("site/feed.xml must contain at least one <entry>")
        entry_titles = [(e.findtext("atom:title", default="", namespaces=ATOM_NS) or "") for e in entries]
        if not any(tag in t for t in entry_titles):
            errors.append(f"site/feed.xml missing release entry for {tag}")
        for idx, entry in enumerate(entries, 1):
            for field in ("atom:id", "atom:title", "atom:updated"):
                if not (entry.findtext(field, default="", namespaces=ATOM_NS) or "").strip():
                    errors.append(f"site/feed.xml entry #{idx} missing {field}")
            link_el = entry.find("atom:link", ATOM_NS)
            href = (link_el.get("href") if link_el is not None else "") or ""
            if not href.startswith(CANONICAL_PREFIX):
                errors.append(f"site/feed.xml entry #{idx} link must start with {CANONICAL_PREFIX} (got {href!r})")

    # RFC 9116 security.txt validation
    sec_text = (site / ".well-known/security.txt").read_text(encoding="utf-8")
    sec_fields: dict[str, list[str]] = {}
    for raw_line in sec_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        sec_fields.setdefault(k.strip().lower(), []).append(v.strip())
    if not sec_fields.get("contact"):
        errors.append("site/.well-known/security.txt missing Contact field")
    expected_canonical = f"{CANONICAL_PREFIX}.well-known/security.txt"
    if sec_fields.get("canonical") != [expected_canonical]:
        errors.append(
            f"site/.well-known/security.txt Canonical must be {expected_canonical!r} "
            f"(got {sec_fields.get('canonical')!r})"
        )
    if sec_fields.get("policy") != [f"{CANONICAL_PREFIX}security/"]:
        errors.append(
            f"site/.well-known/security.txt Policy must be '{CANONICAL_PREFIX}security/' "
            f"(got {sec_fields.get('policy')!r})"
        )
    expires_vals = sec_fields.get("expires", [])
    if len(expires_vals) != 1:
        errors.append("site/.well-known/security.txt must declare exactly one Expires field")
    else:
        try:
            exp_dt = datetime.fromisoformat(expires_vals[0].replace("Z", "+00:00"))
        except ValueError:
            errors.append(f"site/.well-known/security.txt invalid Expires timestamp: {expires_vals[0]!r}")
        else:
            if exp_dt.tzinfo is None:
                errors.append("site/.well-known/security.txt Expires must include timezone (e.g. Z)")
            elif exp_dt <= datetime.now(timezone.utc):
                errors.append(f"site/.well-known/security.txt Expires is in the past: {expires_vals[0]!r}")

    # Zero-telemetry static search index parity with every indexable canonical page
    search_index_text = (site / "search-index.js").read_text(encoding="utf-8")
    indexed_canonicals = {
        f"{CANONICAL_PREFIX}{raw.lstrip('/')}" for raw in SEARCH_URL_RE.findall(search_index_text)
    }
    if indexed_canonicals != indexable_canonicals:
        missing = sorted(indexable_canonicals - indexed_canonicals)
        extra = sorted(indexed_canonicals - indexable_canonicals)
        if missing:
            errors.append(f"site/search-index.js missing canonical page(s): {', '.join(missing)}")
        if extra:
            errors.append(f"site/search-index.js contains unknown page(s): {', '.join(extra)}")

    # Releases page version parity
    releases_html = (site / "releases/index.html").read_text(encoding="utf-8")
    if f'id="{tag}"' not in releases_html:
        errors.append(f"site/releases/index.html missing release anchor id=\"{tag}\"")

    return errors


def _check_local_target_exists(
    site: Path,
    root: Path,
    page_rel: Path,
    raw_url: str,
    kind: str,
    staged: bool = False,
) -> str | None:
    resolved, err = _resolve_site_rel_path(page_rel, raw_url)
    if err:
        return f"site/{page_rel.as_posix()} {kind} {err}"
    assert resolved is not None
    if resolved == "assets/irlume-demo.gif" and not staged:
        if not (root / SHARED_DEMO_GIF).is_file():
            return f"Missing shared asset {SHARED_DEMO_GIF}"
        return None
    if not (site / resolved).is_file():
        scope = "Staged output" if staged else f"site/{page_rel.as_posix()}"
        return f"{scope} missing {kind} target: {resolved} (from {raw_url})"
    return None


def _all_html_files(site: Path) -> list[Path]:
    return sorted(p.relative_to(site) for p in site.rglob("*.html"))


def _check_camera_table(page_label: str, html: str, camera_ids: list[str]) -> list[str]:
    errors: list[str] = []
    tbody_match = re.search(r'<tbody\s+id="cam-tbody">(.*?)</tbody>', html, re.DOTALL)
    if not tbody_match:
        return [f'{page_label} missing <tbody id="cam-tbody">']
    tbody_lower = tbody_match.group(1).lower()
    for usb_id in camera_ids:
        if usb_id not in tbody_lower:
            errors.append(f"{page_label} #cam-tbody missing fleet-evidence USB ID {usb_id}")
    return errors


def check_site(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    site = root / "site"
    if not site.is_dir():
        return ["Missing site/ directory"]

    for rel in REQUIRED_SITE_FILES:
        if not (site / rel).is_file():
            errors.append(f"Missing required site file: site/{rel}")
    if not (root / SHARED_DEMO_GIF).is_file():
        errors.append(f"Missing shared demo GIF: {SHARED_DEMO_GIF}")
    if errors:
        return errors

    index_html = (site / "index.html").read_text(encoding="utf-8")
    hardware_html = (site / "hardware/index.html").read_text(encoding="utf-8")
    app_js = (site / "app.js").read_text(encoding="utf-8")
    style_css = (site / "style.css").read_text(encoding="utf-8")
    noscript_css = (site / "noscript.css").read_text(encoding="utf-8")

    # 1. Version parity with Cargo.toml (chip, JSON-LD softwareVersion, .deb download & install, install.sh)
    version = workspace_version(root)
    tag = f"v{version}"
    expected_deb_url = f"releases/download/{tag}/irlume_{version}_amd64.deb"
    expected_deb_install = f"sudo apt install ./irlume_{version}_amd64.deb"
    expected_script = f"archledger/irlume/{tag}/scripts/install.sh"

    for label, text in (("site/index.html", index_html), ("site/app.js", app_js)):
        if expected_deb_url not in text:
            errors.append(f"{label} missing expected .deb URL ({expected_deb_url})")
        if expected_deb_install not in text:
            errors.append(f"{label} missing expected .deb install command ({expected_deb_install})")
        if expected_script not in text:
            errors.append(f"{label} missing expected install.sh URL ({expected_script})")

    ubuntu_html = (site / "guides/ubuntu/index.html").read_text(encoding="utf-8")
    if expected_deb_install not in ubuntu_html:
        errors.append(f"site/guides/ubuntu/index.html missing expected .deb install command ({expected_deb_install})")
    if expected_script not in ubuntu_html:
        errors.append(f"site/guides/ubuntu/index.html missing expected install.sh URL ({expected_script})")
    arch_html = (site / "guides/arch/index.html").read_text(encoding="utf-8")
    expected_arch_pkg = f"irlume-{version}-1-x86_64.pkg.tar.zst"
    if expected_arch_pkg not in arch_html:
        errors.append(f"site/guides/arch/index.html missing expected Arch release package ({expected_arch_pkg})")

    # 2. Fleet hardware evidence parity (landing HTML, /hardware/ HTML, and JS search table)
    camera_ids = expected_camera_ids(root)
    errors.extend(_check_camera_table("site/index.html", index_html, camera_ids))
    errors.extend(_check_camera_table("site/hardware/index.html", hardware_html, camera_ids))
    app_lower = app_js.lower()
    for usb_id in camera_ids:
        if usb_id not in app_lower:
            errors.append(f"site/app.js CAMERAS missing fleet-evidence USB ID {usb_id}")

    # 3. Audit every HTML page under site/ (CSP, version chip, JSON-LD, assets, links, canonicals)
    html_files = _all_html_files(site)
    indexable_canonicals: set[str] = set()
    og_asset_re = re.compile(
        rf"""content=["']{re.escape(CANONICAL_PREFIX)}(assets/[^"']+)["']"""
    )

    for page_rel in html_files:
        page_label = f"site/{page_rel.as_posix()}"
        html_text = (site / page_rel).read_text(encoding="utf-8")

        if f'<span class="version-chip tabular">{tag}</span>' not in html_text:
            errors.append(f"{page_label} version-chip does not match Cargo.toml ({tag})")

        auditor = _SiteHtmlAuditor(page_label)
        auditor.feed(html_text)
        auditor.close()
        errors.extend(auditor.errors)

        if len(auditor.csp_values) != 1:
            errors.append(f"{page_label} must contain exactly one Content-Security-Policy meta tag")
        else:
            errors.extend(_validate_csp_policy(auditor.csp_values[0], EXPECTED_CSP_DIRECTIVES, page_label))

        for raw_asset in sorted(auditor.local_files):
            err = _check_local_target_exists(site, root, page_rel, raw_asset, "asset")
            if err:
                errors.append(err)
        for raw_link in sorted(auditor.internal_links):
            err = _check_local_target_exists(site, root, page_rel, raw_link, "internal link")
            if err:
                errors.append(err)

        # Repository doc links and wiki guard
        if "github.com/archledger/irlume/wiki" in html_text:
            errors.append(f"{page_label} links to turned-off GitHub Wiki")
        for rel_doc in sorted(set(REPO_BLOB_RE.findall(html_text))):
            if not (root / rel_doc).exists():
                errors.append(f"{page_label} links to missing repo path: {rel_doc}")

        # Canonical URL and OG/Twitter image parity
        expected_canonical = expected_canonical_url(page_rel)
        if expected_canonical is None:
            if not any("noindex" in val for val in auditor.robots_values):
                errors.append(f"{page_label} must declare <meta name=\"robots\" content=\"noindex\">")
        else:
            indexable_canonicals.add(expected_canonical)
            if auditor.canonical_hrefs != [expected_canonical]:
                errors.append(
                    f"{page_label} missing canonical URL {expected_canonical} "
                    f"(got {auditor.canonical_hrefs!r})"
                )
            if len(auditor.meta_descriptions) != 1 or not auditor.meta_descriptions[0]:
                errors.append(f"{page_label} must declare one non-empty meta description")
            elif len(auditor.meta_descriptions[0]) > MAX_META_DESCRIPTION_LEN:
                errors.append(
                    f"{page_label} meta description too long ({len(auditor.meta_descriptions[0])} > "
                    f"{MAX_META_DESCRIPTION_LEN} chars)"
                )
            if auditor.og_meta.get("og:site_name") != ["irlume"]:
                errors.append(
                    f"{page_label} must declare og:site_name='irlume' "
                    f"(got {auditor.og_meta.get('og:site_name')!r})"
                )
            og_images = auditor.og_meta.get("og:image", [])
            twitter_images = auditor.twitter_meta.get("twitter:image", [])
            if len(og_images) != 1 or not og_images[0].startswith(CANONICAL_PREFIX):
                errors.append(
                    f"{page_label} must declare one {CANONICAL_PREFIX}{OG_CARD_REL} og:image "
                    f"(got {og_images!r})"
                )
            else:
                og_rel, og_err = _resolve_site_rel_path(
                    Path("index.html"), "/" + og_images[0][len(CANONICAL_PREFIX):]
                )
                if og_err or og_rel != OG_CARD_REL:
                    errors.append(
                        f"{page_label} og:image must resolve to {OG_CARD_REL} "
                        f"(got {og_err or og_rel!r})"
                    )
                else:
                    og_types = auditor.og_meta.get("og:image:type", [])
                    if og_types != ["image/png"]:
                        errors.append(
                            f"{page_label} og:image:type must be ['image/png'] (got {og_types!r})"
                        )
                    w_vals = auditor.og_meta.get("og:image:width", [])
                    h_vals = auditor.og_meta.get("og:image:height", [])
                    expected_w, expected_h = OG_CARD_DIMENSIONS
                    if w_vals != [str(expected_w)] or h_vals != [str(expected_h)]:
                        errors.append(
                            f"{page_label} og:image:width/height ({w_vals!r}x{h_vals!r}) "
                            f"does not match {OG_CARD_REL} ({expected_w}x{expected_h})"
                        )
            if len(twitter_images) != 1 or not twitter_images[0].startswith(CANONICAL_PREFIX):
                errors.append(
                    f"{page_label} must declare one {CANONICAL_PREFIX}{OG_CARD_REL} twitter:image "
                    f"(got {twitter_images!r})"
                )
            else:
                tw_rel, tw_err = _resolve_site_rel_path(
                    Path("index.html"), "/" + twitter_images[0][len(CANONICAL_PREFIX):]
                )
                if tw_err or tw_rel != OG_CARD_REL:
                    errors.append(
                        f"{page_label} twitter:image must resolve to {OG_CARD_REL} "
                        f"(got {tw_err or tw_rel!r})"
                    )

        for m in og_asset_re.finditer(html_text):
            rel_og = m.group(1)
            if rel_og != "assets/irlume-demo.gif" and not (site / rel_og).is_file():
                errors.append(f"{page_label} OG/Twitter image missing from site/: {rel_og}")

        if page_rel.as_posix() == "index.html":
            software_versions: list[str] = []
            same_as_urls: set[str] = set()
            for doc in auditor.jsonld_docs:
                nodes = doc.get("@graph", [doc])
                for node in nodes:
                    if isinstance(node, dict) and node.get("@type") == "SoftwareApplication":
                        software_versions.append(str(node.get("softwareVersion", "")))
                        raw_same_as = node.get("sameAs", [])
                        if isinstance(raw_same_as, list):
                            same_as_urls.update(str(item) for item in raw_same_as)
            if software_versions != [version]:
                errors.append(
                    f"site/index.html JSON-LD SoftwareApplication softwareVersion must match Cargo.toml "
                    f"({version!r}, got {software_versions!r})"
                )
            for req_url in REQUIRED_SAME_AS:
                if req_url not in same_as_urls:
                    errors.append(
                        f"site/index.html JSON-LD SoftwareApplication sameAs missing {req_url}"
                    )

    # 4. JS asset references, repo doc links, and style mutation guard
    js_assets = sorted(set(LOCAL_ASSET_RE.findall(app_js)))
    if not js_assets:
        errors.append("No local assets referenced in site/app.js")
    for rel_asset in js_assets:
        err = _check_local_target_exists(site, root, Path("index.html"), rel_asset, "JS asset")
        if err:
            errors.append(err)

    for js_path in sorted(site.rglob("*.js")):
        js_rel = f"site/{js_path.relative_to(site).as_posix()}"
        js_text = js_path.read_text(encoding="utf-8")
        if ".style." in js_text or ".style[" in js_text:
            errors.append(f"{js_rel} mutates element.style directly (use CSS classes for strict CSP)")
        if "github.com/archledger/irlume/wiki" in js_text:
            errors.append(f"{js_rel} links to turned-off GitHub Wiki")
        for rel_doc in sorted(set(REPO_BLOB_RE.findall(js_text))):
            if not (root / rel_doc).exists():
                errors.append(f"{js_rel} links to missing repo path: {rel_doc}")

    # 5. CSS external-resource check
    for css_name, css_text in (("site/style.css", style_css), ("site/noscript.css", noscript_css)):
        if CSS_EXTERNAL_RE.search(css_text):
            errors.append(f"{css_name} contains an external @import or url()")

    # 6. Binary assets, Cloudflare Pages _headers, robots.txt, sitemap.xml, GEO, IndexNow, feed, security.txt, search parity
    errors.extend(_check_binary_assets(site))
    errors.extend(_check_headers_file(site))
    errors.extend(_check_robots_and_sitemap(site, indexable_canonicals))
    errors.extend(_check_geo_and_indexnow(site, root, version, indexable_canonicals))
    errors.extend(_check_feed_security_and_search(site, version, indexable_canonicals))

    # 7. Writing hygiene: zero Unicode em dashes across all text files under site/
    text_exts = {".html", ".js", ".css", ".txt", ".xml"}
    for path in sorted(site.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix in text_exts or path.name == "_headers":
            rel_label = f"site/{path.relative_to(site).as_posix()}"
            if "\u2014" in path.read_text(encoding="utf-8"):
                errors.append(f"{rel_label} contains a Unicode em dash (U+2014)")

    return errors


def _validate_build_target(out_dir: Path, root: Path) -> list[str]:
    """Refuse dangerous or non-empty --build targets before any removal or copy."""
    if out_dir.is_symlink():
        return [f"Refusing to build into symlink target: {out_dir}"]
    root_res = root.resolve()
    site_res = (root / "site").resolve()
    gif_res = (root / SHARED_DEMO_GIF).resolve()
    out_res = out_dir.resolve()

    if out_res == root_res:
        return [f"Refusing to overwrite repository root: {out_res}"]
    if root_res.is_relative_to(out_res):
        return [f"Refusing to overwrite ancestor of repository root: {out_res}"]
    if out_res == site_res or out_res.is_relative_to(site_res) or site_res.is_relative_to(out_res):
        return [f"Refusing to build inside or over site/: {out_res}"]
    if gif_res.is_relative_to(out_res):
        return [f"Refusing to overwrite directory containing {SHARED_DEMO_GIF}: {out_res}"]
    if out_res.exists():
        if not out_res.is_dir():
            return [f"Refusing to overwrite existing non-directory target: {out_res}"]
        if any(out_res.iterdir()):
            return [
                f"Refusing to overwrite existing non-empty target directory: {out_res} "
                "(remove it explicitly before rebuilding)"
            ]
    return []


def build_site(out_dir: Path, root: Path = ROOT) -> list[str]:
    target_errors = _validate_build_target(out_dir, root)
    if target_errors:
        return target_errors

    errors = check_site(root)
    if errors:
        return errors

    out_res = out_dir.resolve()
    if out_res.exists():
        out_res.rmdir()
    shutil.copytree(root / "site", out_res)
    assets_dir = out_res / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / SHARED_DEMO_GIF, assets_dir / "irlume-demo.gif")

    # Verify every local asset and internal link referenced by staged HTML/JS exists in _site/.
    for page_rel in _all_html_files(out_res):
        html_text = (out_res / page_rel).read_text(encoding="utf-8")
        staged_auditor = _SiteHtmlAuditor(f"staged/{page_rel.as_posix()}")
        staged_auditor.feed(html_text)
        staged_auditor.close()
        for raw_asset in sorted(staged_auditor.local_files):
            err = _check_local_target_exists(out_res, root, page_rel, raw_asset, "asset", staged=True)
            if err:
                errors.append(err)
        for raw_link in sorted(staged_auditor.internal_links):
            err = _check_local_target_exists(out_res, root, page_rel, raw_link, "internal link", staged=True)
            if err:
                errors.append(err)

    app_js = (out_res / "app.js").read_text(encoding="utf-8")
    for rel_asset in sorted(set(LOCAL_ASSET_RE.findall(app_js))):
        err = _check_local_target_exists(out_res, root, Path("index.html"), rel_asset, "JS asset", staged=True)
        if err:
            errors.append(err)

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and stage the irlume.org static site.")
    parser.add_argument("--check", action="store_true", help="Verify site/ parity and hygiene.")
    parser.add_argument(
        "--build",
        type=Path,
        metavar="DIR",
        help="Validate and stage deployable static site into DIR.",
    )
    args = parser.parse_args(argv)
    if not args.check and args.build is None:
        args.check = True

    errors = build_site(args.build, ROOT) if args.build is not None else check_site(ROOT)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    if args.build is not None:
        print(f"OK: validated and staged site/ into {args.build}")
    else:
        print("OK: site/ parity, assets, links, SEO files, and CSP hygiene verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

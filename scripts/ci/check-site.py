#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Validate and stage the GitHub Pages site (`site/`).

Checks parity between the static landing page under `site/` and the repository:
- Version strings and release download / install commands agree with
  `Cargo.toml`.
- Every measured host USB ID in `docs/hardware/fleet-evidence.json` appears in
  both static `site/index.html` and `site/app.js`.
- Every local `assets/...` image referenced by `site/index.html` or
  `site/app.js` exists (reusing `docs/assets/irlume-demo.gif` at stage time).
- Every `https://github.com/archledger/irlume/blob/main/...` link points to a
  file that exists in the repository, and no turned-off wiki link appears.
- Strict CSP hygiene verified via HTML/CSS parsing: self-only directives
  (`default-src 'none'`, `style-src 'self'`, `script-src 'self'`,
  `img-src 'self'`, `base-uri 'none'`, `form-action 'none'`), zero external
  script/stylesheet/image/CSS resources, zero inline `<script>`/`<style>`
  blocks, zero `style=` / `on*=` attributes, zero `javascript:` / `data:` URLs,
  zero `.style.` mutations in `app.js`, and zero Unicode em dashes (`U+2014`).

With `--build <dir>`, refuses unsafe targets (symlinks, repository root,
ancestors, `site/`, any directory containing `docs/assets/irlume-demo.gif`,
existing files, or any existing non-empty directory), stages the complete
static output (copying `site/` plus `docs/assets/irlume-demo.gif`), and
verifies every referenced asset is present.
"""

from __future__ import annotations

import argparse
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
SHARED_DEMO_GIF = Path("docs/assets/irlume-demo.gif")
REQUIRED_SITE_FILES = (
    ".nojekyll",
    "index.html",
    "style.css",
    "noscript.css",
    "theme-init.js",
    "app.js",
    "favicon.svg",
)
CANONICAL_PREFIX = "https://archledger.github.io/irlume/"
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


def _is_external_or_unsafe_url(value: str) -> bool:
    v = value.strip().lower()
    return v.startswith(("http://", "https://", "//", "data:", "javascript:", "vbscript:"))


def _normalize_local_asset_url(url_part: str) -> str:
    clean = url_part.split("#", 1)[0].split("?", 1)[0].strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean


class _SiteHtmlAuditor(HTMLParser):
    """Parse site/index.html to enforce strict CSP and self-hosted asset rules."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.errors: list[str] = []
        self.csp_values: list[str] = []
        self.canonical_hrefs: list[str] = []
        self.local_assets: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            val = "" if v is None else v
            if kl == "style":
                self.errors.append(f"site/index.html <{tag_l}> contains an inline style= attribute")
            elif kl.startswith("on"):
                self.errors.append(f"site/index.html <{tag_l}> contains an inline event handler ({kl}=)")
            if kl in ("href", "src", "action", "formaction") and val.strip().lower().startswith(("javascript:", "vbscript:")):
                self.errors.append(f"site/index.html <{tag_l} {kl}=...> uses an unsafe script URL")
            if kl in attr_map:
                self.errors.append(f"site/index.html <{tag_l}> contains duplicate attribute {kl!r}")
                continue
            attr_map[kl] = val

        if tag_l == "style":
            self.errors.append("site/index.html contains an inline <style> block")
        elif tag_l == "script":
            src = attr_map.get("src", "").strip()
            if not src:
                self.errors.append("site/index.html contains an inline <script> block")
            elif _is_external_or_unsafe_url(src):
                self.errors.append(f"site/index.html <script src> must be local: {src}")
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
                        self.errors.append(f"site/index.html <{tag_l} {key}> must be local: {url_part}")
                    else:
                        clean = _normalize_local_asset_url(url_part)
                        if clean:
                            self.local_assets.add(clean)
        elif tag_l == "link":
            rel_tokens = {tok.lower() for tok in attr_map.get("rel", "").split()}
            href = attr_map.get("href", "").strip()
            if "canonical" in rel_tokens and href:
                self.canonical_hrefs.append(href)
            if rel_tokens & {"stylesheet", "icon", "preload", "modulepreload", "manifest"}:
                if href and _is_external_or_unsafe_url(href):
                    self.errors.append(f"site/index.html <link rel=\"{attr_map.get('rel', '')}\"> must be local: {href}")
        elif tag_l == "meta":
            if attr_map.get("http-equiv", "").strip().lower() == "content-security-policy":
                self.csp_values.append(attr_map.get("content", "").strip())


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


def _parse_csp(policy: str) -> tuple[dict[str, str], list[str]]:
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
            errors.append(f"site/index.html CSP contains duplicate directive {name!r}")
            continue
        parsed[name] = val
    return parsed, errors


def _referenced_local_assets(html_assets: set[str], index_html: str, app_js: str) -> list[str]:
    return sorted(
        set(html_assets)
        | set(LOCAL_ASSET_RE.findall(index_html))
        | set(LOCAL_ASSET_RE.findall(app_js))
    )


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
    app_js = (site / "app.js").read_text(encoding="utf-8")
    style_css = (site / "style.css").read_text(encoding="utf-8")
    noscript_css = (site / "noscript.css").read_text(encoding="utf-8")
    theme_init_js = (site / "theme-init.js").read_text(encoding="utf-8")

    # 1. Version parity with Cargo.toml (chip, .deb download, apt install line, install.sh)
    version = workspace_version(root)
    tag = f"v{version}"
    expected_deb_url = f"releases/download/{tag}/irlume_{version}_amd64.deb"
    expected_deb_install = f"sudo apt install ./irlume_{version}_amd64.deb"
    expected_script = f"archledger/irlume/{tag}/scripts/install.sh"

    if f'<span class="version-chip tabular">{tag}</span>' not in index_html:
        errors.append(f"site/index.html version-chip does not match Cargo.toml ({tag})")
    for label, text in (("site/index.html", index_html), ("site/app.js", app_js)):
        if expected_deb_url not in text:
            errors.append(f"{label} missing expected .deb URL ({expected_deb_url})")
        if expected_deb_install not in text:
            errors.append(f"{label} missing expected .deb install command ({expected_deb_install})")
        if expected_script not in text:
            errors.append(f"{label} missing expected install.sh URL ({expected_script})")

    # 2. Fleet hardware evidence parity (both static HTML and JS search table)
    tbody_match = re.search(
        r'<tbody\s+id="cam-tbody">(.*?)</tbody>', index_html, re.DOTALL
    )
    if not tbody_match:
        errors.append('site/index.html missing <tbody id="cam-tbody">')
    else:
        tbody_lower = tbody_match.group(1).lower()
        app_lower = app_js.lower()
        for usb_id in expected_camera_ids(root):
            if usb_id not in tbody_lower:
                errors.append(
                    f"site/index.html #cam-tbody missing fleet-evidence USB ID {usb_id}"
                )
            if usb_id not in app_lower:
                errors.append(
                    f"site/app.js CAMERAS missing fleet-evidence USB ID {usb_id}"
                )

    # 3. Strict CSP & external-resource audit via HTMLParser + CSS scan
    auditor = _SiteHtmlAuditor()
    auditor.feed(index_html)
    auditor.close()
    errors.extend(auditor.errors)

    # 4. Local asset completeness (parsed HTML src/srcset + JS asset refs + shared demo GIF)
    referenced_assets = _referenced_local_assets(auditor.local_assets, index_html, app_js)
    if not referenced_assets:
        errors.append("No local assets referenced in site/index.html or site/app.js")
    for rel_asset in referenced_assets:
        if rel_asset.startswith("/") or ".." in Path(rel_asset).parts:
            errors.append(f"Referenced local asset escapes site/: {rel_asset}")
        elif rel_asset == "assets/irlume-demo.gif":
            if not (root / SHARED_DEMO_GIF).is_file():
                errors.append(f"Missing shared asset {SHARED_DEMO_GIF}")
        elif not (site / rel_asset).is_file():
            errors.append(f"Referenced asset missing from site/: {rel_asset}")

    if len(auditor.csp_values) != 1:
        errors.append("site/index.html must contain exactly one Content-Security-Policy meta tag")
    else:
        policy = auditor.csp_values[0]
        if "unsafe-inline" in policy or "unsafe-eval" in policy:
            errors.append("site/index.html CSP must not allow unsafe-inline or unsafe-eval")
        parsed_csp, csp_errors = _parse_csp(policy)
        errors.extend(csp_errors)
        for directive, expected_val in EXPECTED_CSP_DIRECTIVES.items():
            actual_val = parsed_csp.get(directive)
            if actual_val != expected_val:
                errors.append(
                    f"site/index.html CSP directive {directive} must be {expected_val!r} (got {actual_val!r})"
                )
        for directive in sorted(set(parsed_csp) - set(EXPECTED_CSP_DIRECTIVES)):
            errors.append(
                f"site/index.html CSP contains unexpected directive {directive!r} "
                "(only the 6 declared strict directives are permitted)"
            )

    if ".style." in app_js or ".style[" in app_js:
        errors.append("site/app.js mutates element.style directly (use CSS classes for strict CSP)")

    for css_name, css_text in (("site/style.css", style_css), ("site/noscript.css", noscript_css)):
        if CSS_EXTERNAL_RE.search(css_text):
            errors.append(f"{css_name} contains an external @import or url()")

    # 5. Repository doc links exist and no turned-off wiki links appear
    for name, text in (("site/index.html", index_html), ("site/app.js", app_js)):
        if "github.com/archledger/irlume/wiki" in text:
            errors.append(f"{name} links to turned-off GitHub Wiki")
        for rel_doc in sorted(set(REPO_BLOB_RE.findall(text))):
            if not (root / rel_doc).exists():
                errors.append(f"{name} links to missing repo path: {rel_doc}")

    # 6. Canonical URL & OG/Twitter image asset parity
    if CANONICAL_PREFIX not in auditor.canonical_hrefs:
        errors.append(f"site/index.html missing canonical URL {CANONICAL_PREFIX}")

    for m in re.finditer(
        r"""content=["']https://archledger\.github\.io/irlume/(assets/[^"']+)["']""",
        index_html,
    ):
        rel_og = m.group(1)
        if rel_og != "assets/irlume-demo.gif" and not (site / rel_og).is_file():
            errors.append(f"site/index.html OG/Twitter image missing from site/: {rel_og}")

    # 7. Writing hygiene: zero Unicode em dashes
    for name, text in (
        ("site/index.html", index_html),
        ("site/app.js", app_js),
        ("site/style.css", style_css),
        ("site/noscript.css", noscript_css),
        ("site/theme-init.js", theme_init_js),
    ):
        if "\u2014" in text:
            errors.append(f"{name} contains a Unicode em dash (U+2014)")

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

    # Verify every local asset referenced by HTML/JS exists in the staged output.
    index_html = (out_res / "index.html").read_text(encoding="utf-8")
    app_js = (out_res / "app.js").read_text(encoding="utf-8")
    staged_auditor = _SiteHtmlAuditor()
    staged_auditor.feed(index_html)
    staged_auditor.close()
    for rel_asset in _referenced_local_assets(staged_auditor.local_assets, index_html, app_js):
        if rel_asset.startswith("/") or ".." in Path(rel_asset).parts:
            errors.append(f"Staged output references asset escaping output dir: {rel_asset}")
        elif not (out_res / rel_asset).is_file():
            errors.append(f"Staged output missing asset: {rel_asset}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and stage the GitHub Pages site.")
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
        print("OK: site/ parity, assets, CSP hygiene, and repo links verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

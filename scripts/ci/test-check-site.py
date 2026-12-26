#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Tests for scripts/ci/check-site.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("check_site", ROOT / "scripts/ci/check-site.py")
assert SPEC and SPEC.loader
check_site = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_site)


def copy_minimal_repo(dst: Path) -> None:
    """Copy the files check-site.py inspects into a throwaway fixture tree."""
    shutil.copy2(ROOT / "Cargo.toml", dst / "Cargo.toml")
    (dst / "docs/hardware").mkdir(parents=True)
    shutil.copy2(
        ROOT / "docs/hardware/fleet-evidence.json",
        dst / "docs/hardware/fleet-evidence.json",
    )
    (dst / "docs/assets").mkdir(parents=True)
    shutil.copy2(ROOT / "docs/assets/irlume-demo.gif", dst / "docs/assets/irlume-demo.gif")
    shutil.copytree(ROOT / "site", dst / "site")

    # Stub every repo doc path referenced by any HTML page, llms.txt, llms-full.txt, or site/app.js.
    repo_refs: set[str] = set(
        check_site.REPO_BLOB_RE.findall((ROOT / "site/app.js").read_text(encoding="utf-8"))
    )
    for txt_file in (ROOT / "site/llms.txt", ROOT / "site/llms-full.txt"):
        if txt_file.is_file():
            repo_refs.update(check_site.REPO_BLOB_RE.findall(txt_file.read_text(encoding="utf-8")))
    for html_file in (ROOT / "site").rglob("*.html"):
        repo_refs.update(check_site.REPO_BLOB_RE.findall(html_file.read_text(encoding="utf-8")))
    for rel in repo_refs:
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("stub\n", encoding="utf-8")


class SiteParityTests(unittest.TestCase):
    def test_real_repo_passes_check_and_build(self) -> None:
        self.assertEqual(check_site.check_site(ROOT), [])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "_site"
            self.assertEqual(check_site.build_site(out, ROOT), [])
            for rel in (
                "_headers",
                "robots.txt",
                "sitemap.xml",
                "feed.xml",
                ".well-known/security.txt",
                "llms.txt",
                "llms-full.txt",
                check_site.INDEXNOW_KEY_FILE,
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
                "search-index.js",
                "search.js",
                "favicon.ico",
                "favicon.svg",
                "assets/og-card.png",
                "assets/irlume-demo.gif",
                "assets/tui-step-overview.png",
                "assets/tui-adv-diagnostics.png",
            ):
                self.assertTrue((out / rel).is_file(), f"Missing staged file: {rel}")

    def test_build_refuses_unsafe_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            copy_minimal_repo(repo)

            # Repo root, parent ancestor, site/, docs/, existing non-empty subdirs,
            # files, and symlinks must be refused untouched.
            scripts_dir = repo / "scripts"
            scripts_dir.mkdir(exist_ok=True)
            kept_script = scripts_dir / "keep.py"
            kept_script.write_text("# keep\n", encoding="utf-8")
            existing_file = Path(tmp) / "not-a-dir.txt"
            existing_file.write_text("file\n", encoding="utf-8")

            for bad in (
                repo,
                repo.parent,
                repo / "site",
                repo / "site/assets",
                repo / "docs",
                scripts_dir,
                existing_file,
            ):
                errs = check_site.build_site(bad, repo)
                self.assertTrue(errs, f"Expected refusal for {bad}")
                self.assertTrue((repo / "site/index.html").is_file())
            self.assertTrue(kept_script.is_file())
            self.assertTrue(existing_file.is_file())

            # An empty directory succeeds once, then a second build refuses to clobber it.
            out_dir = Path(tmp) / "empty-out"
            out_dir.mkdir()
            self.assertEqual(check_site.build_site(out_dir, repo), [])
            second_errs = check_site.build_site(out_dir, repo)
            self.assertTrue(any("non-empty" in e for e in second_errs), second_errs)

            real_dir = Path(tmp) / "real-out"
            real_dir.mkdir()
            marker = real_dir / "keep.txt"
            marker.write_text("do not delete\n", encoding="utf-8")
            link = Path(tmp) / "link-out"
            link.symlink_to(real_dir)
            errs = check_site.build_site(link, repo)
            self.assertTrue(any("symlink" in e for e in errs), errs)
            self.assertTrue(marker.is_file())

    def test_stale_version_jsonld_and_partial_deb_install_line_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            ver = check_site.workspace_version(repo)
            stale = "0.0.0-stale"
            self.assertNotEqual(ver, stale)
            html_path = repo / "site/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8")
                .replace(f"v{ver}", f"v{stale}")
                .replace(f'"softwareVersion": "{ver}"', f'"softwareVersion": "{stale}"'),
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("version-chip" in e for e in errs), errs)
            self.assertTrue(any("softwareVersion" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            ver = check_site.workspace_version(repo)
            stale = "0.0.0-stale"
            js_path = repo / "site/app.js"
            js_path.write_text(
                js_path.read_text(encoding="utf-8").replace(
                    f"sudo apt install ./irlume_{ver}_amd64.deb",
                    f"sudo apt install ./irlume_{stale}_amd64.deb",
                ),
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("install command" in e for e in errs), errs)

    def test_unquoted_and_query_image_asset_refs_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8").replace(
                    "</body>",
                    '<img src=assets/missing-unquoted.png alt="x">'
                    '<img src="assets/missing-query.png?v=2" alt="y">'
                    '<picture><source srcset="assets/missing-srcset.png?v=3 2x"></picture>'
                    "</body>",
                ),
                encoding="utf-8",
            )
            js_path = repo / "site/app.js"
            js_path.write_text(
                js_path.read_text(encoding="utf-8")
                + '\nconst missingQuery = "assets/missing-js.png?v=4#frag";\n',
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            for name in (
                "assets/missing-unquoted.png",
                "assets/missing-query.png",
                "assets/missing-srcset.png",
                "assets/missing-js.png",
            ):
                self.assertTrue(any(name in e for e in errs), f"Missing error for {name}: {errs}")

    def test_duplicate_attrs_duplicate_csp_and_override_csp_directives_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8").replace(
                    'http-equiv="Content-Security-Policy" content="',
                    'http-equiv="Content-Security-Policy" content="default-src *" content="',
                ),
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("duplicate attribute" in e for e in errs), errs)
            self.assertTrue(any("CSP directive default-src" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8").replace(
                    "default-src 'none';",
                    "script-src *; default-src 'none';",
                ),
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("duplicate directive" in e and "script-src" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8").replace(
                    "form-action 'none'",
                    "form-action 'none'; script-src-elem 'none'; style-src-elem 'self'",
                ),
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("unexpected directive" in e and "script-src-elem" in e for e in errs), errs)
            self.assertTrue(any("unexpected directive" in e and "style-src-elem" in e for e in errs), errs)

    def test_missing_camera_id_fails_in_index_hardware_and_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8").replace("046d:085e", "0000:0000"),
                encoding="utf-8",
            )
            hw_path = repo / "site/hardware/index.html"
            hw_path.write_text(
                hw_path.read_text(encoding="utf-8").replace("3277:0059", "0000:0000"),
                encoding="utf-8",
            )
            js_path = repo / "site/app.js"
            js_path.write_text(
                js_path.read_text(encoding="utf-8").replace("3443:930d", "0000:0000"),
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("site/index.html #cam-tbody" in e and "046d:085e" in e for e in errs), errs)
            self.assertTrue(any("site/hardware/index.html #cam-tbody" in e and "3277:0059" in e for e in errs), errs)
            self.assertTrue(any("CAMERAS" in e and "3443:930d" in e for e in errs), errs)

    def test_inline_script_invalid_jsonld_style_and_js_style_mutation_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8").replace(
                    "</body>",
                    '<div style=color:red onclick="x()"></div>'
                    '<a href="javascript:void(0)">x</a>'
                    "<script>alert(1)</script>"
                    '<script type="application/ld+json">{bad json</script></body>',
                ),
                encoding="utf-8",
            )
            js_path = repo / "site/app.js"
            js_path.write_text(
                js_path.read_text(encoding="utf-8") + "\ndocument.body.style.color = 'red';\n",
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("inline <script>" in e for e in errs), errs)
            self.assertTrue(any("invalid JSON-LD" in e for e in errs), errs)
            self.assertTrue(any("inline style=" in e for e in errs), errs)
            self.assertTrue(any("event handler" in e for e in errs), errs)
            self.assertTrue(any("unsafe script URL" in e for e in errs), errs)
            self.assertTrue(any("element.style" in e for e in errs), errs)

    def test_external_resources_reversed_link_attrs_and_weak_csp_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8")
                .replace(
                    "script-src 'self'",
                    "script-src 'self' https://cdn.example",
                )
                .replace(
                    "</head>",
                    '<link href="https://cdn.example/a.css" rel="stylesheet"><script src=https://cdn.example/x.js></script></head>',
                ),
                encoding="utf-8",
            )
            css_path = repo / "site/style.css"
            css_path.write_text(
                css_path.read_text(encoding="utf-8")
                + '\n@import url("https://cdn.example/font.css");\n/* \u2014 */\n',
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("CSP directive script-src" in e for e in errs), errs)
            self.assertTrue(any('<link rel="stylesheet">' in e for e in errs), errs)
            self.assertTrue(any("<script src>" in e for e in errs), errs)
            self.assertTrue(any("external @import or url()" in e for e in errs), errs)
            self.assertTrue(any("style.css" in e and "em dash" in e for e in errs), errs)

    def test_broken_repo_doc_link_broken_internal_link_and_html_em_dash_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/compare/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8")
                .replace("docs/security/AUDIT-GUIDE.md", "docs/DOES_NOT_EXIST.md")
                .replace('href="../hardware/"', 'href="../ghost-page/"')
                + "<!-- \u2014 -->",
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("DOES_NOT_EXIST.md" in e for e in errs), errs)
            self.assertTrue(any("ghost-page" in e for e in errs), errs)
            self.assertTrue(any("compare/index.html" in e and "em dash" in e for e in errs), errs)

    def test_robots_sitemap_and_headers_drift_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            (repo / "site/robots.txt").write_text(
                "User-agent: *\nDisallow: / #maintenance\n",
                encoding="utf-8",
            )
            (repo / "site/sitemap.xml").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>https://irlume.org/</loc></url>"
                "</urlset>\n",
                encoding="utf-8",
            )
            (repo / "site/_headers").write_text(
                "/*\n  Content-Security-Policy: default-src *\n",
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("robots.txt missing" in e for e in errs), errs)
            self.assertTrue(any("Disallow: /" in e for e in errs), errs)
            self.assertTrue(any("sitemap.xml missing canonical" in e for e in errs), errs)
            self.assertTrue(any("_headers" in e and "default-src" in e for e in errs), errs)
            self.assertTrue(any("x-content-type-options" in e for e in errs), errs)

    def test_query_only_internal_link_resolves_to_current_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            html_path = repo / "site/compare/index.html"
            html_path.write_text(
                html_path.read_text(encoding="utf-8").replace(
                    "</body>",
                    '<a href="?view=compact">Compact</a></body>',
                ),
                encoding="utf-8",
            )
            self.assertEqual(check_site.check_site(repo), [])

    def test_corrupt_favicon_and_og_image_drift_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            # Non-ICO header and directory-only truncated ICO (header + entries, no payloads).
            self.assertFalse(check_site._is_valid_ico(b"not an ico"))
            ico_bytes = (repo / "site/favicon.ico").read_bytes()
            (repo / "site/favicon.ico").write_bytes(ico_bytes[:54])
            # Truncated 24-byte PNG prefix (valid signature + IHDR width/height, missing rest).
            og_bytes = (repo / "site/assets/og-card.png").read_bytes()
            (repo / "site/assets/og-card.png").write_bytes(og_bytes[:24])

            index_path = repo / "site/index.html"
            index_path.write_text(
                index_path.read_text(encoding="utf-8").replace(
                    '<meta property="og:image:width" content="1200">',
                    '<meta property="og:image:width" content="968">',
                ),
                encoding="utf-8",
            )
            compare_path = repo / "site/compare/index.html"
            compare_path.write_text(
                compare_path.read_text(encoding="utf-8")
                .replace(
                    '<meta property="og:image" content="https://irlume.org/assets/og-card.png">',
                    '<meta property="og:image" content="https://irlume.org/assets/tui-step-overview.png">',
                )
                .replace(
                    '<meta name="twitter:image" content="https://irlume.org/assets/og-card.png">',
                    '<meta name="twitter:image" content="https://irlume.org/assets/tui-step-overview.png">',
                ),
                encoding="utf-8",
            )
            errs = check_site.check_site(repo)
            self.assertTrue(any("favicon.ico" in e for e in errs), errs)
            self.assertTrue(any("og-card.png" in e and "1200x630" in e for e in errs), errs)
            self.assertTrue(any("og:image:width/height" in e for e in errs), errs)
            self.assertTrue(any("compare/index.html og:image must resolve" in e for e in errs), errs)
            self.assertTrue(any("compare/index.html twitter:image must resolve" in e for e in errs), errs)

    def test_geo_llms_indexnow_sameas_and_meta_description_drift_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            ver = check_site.workspace_version(repo)

            (repo / "site/llms.txt").write_text(
                (repo / "site/llms.txt")
                .read_text(encoding="utf-8")
                .replace(f"v{ver}", "v0.0.0-stale")
                .replace("https://irlume.org/guides/fedora/", "https://irlume.org/guides/removed/"),
                encoding="utf-8",
            )
            (repo / "site/llms-full.txt").write_text(
                (repo / "site/llms-full.txt")
                .read_text(encoding="utf-8")
                .replace(f"sudo apt install ./irlume_{ver}_amd64.deb", "sudo apt install ./stale.deb"),
                encoding="utf-8",
            )
            (repo / "site" / check_site.INDEXNOW_KEY_FILE).write_text("bad-key\n", encoding="utf-8")

            index_path = repo / "site/index.html"
            index_path.write_text(
                index_path.read_text(encoding="utf-8")
                .replace("https://alternativeto.net/software/irlume/about/", "https://example.invalid/")
                .replace('<meta property="og:site_name" content="irlume">', ""),
                encoding="utf-8",
            )
            fedora_path = repo / "site/guides/fedora/index.html"
            fedora_path.write_text(
                fedora_path.read_text(encoding="utf-8").replace(
                    '<meta name="description" content="',
                    '<meta name="description" content="' + ("x" * 170),
                ),
                encoding="utf-8",
            )

            errs = check_site.check_site(repo)
            self.assertTrue(any("llms.txt missing current version" in e for e in errs), errs)
            self.assertTrue(any("llms.txt missing canonical page URL: https://irlume.org/guides/fedora/" in e for e in errs), errs)
            self.assertTrue(any("llms-full.txt missing expected .deb install command" in e for e in errs), errs)
            self.assertTrue(any(check_site.INDEXNOW_KEY_FILE in e for e in errs), errs)
            self.assertTrue(any("sameAs missing https://alternativeto.net/software/irlume/about/" in e for e in errs), errs)
            self.assertTrue(any("og:site_name" in e for e in errs), errs)
            self.assertTrue(any("guides/fedora/index.html meta description too long" in e for e in errs), errs)

    def test_llms_full_stale_headings_with_current_install_commands_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            ver = check_site.workspace_version(repo)
            stale = "0.0.0-stale"
            self.assertNotEqual(ver, stale)

            # Mutate only the two versioned headings in llms-full.txt while keeping
            # the current install.sh tag and .deb command intact.
            llms_full = repo / "site/llms-full.txt"
            llms_full.write_text(
                llms_full.read_text(encoding="utf-8")
                .replace(
                    f"# irlume: Complete Technical Reference (v{ver})",
                    f"# irlume: Complete Technical Reference (v{stale})",
                )
                .replace(
                    f"## Installation by Linux distribution (v{ver})",
                    f"## Installation by Linux distribution (v{stale})",
                ),
                encoding="utf-8",
            )
            # Also mutate only the release declaration in llms.txt while keeping
            # the current tag present elsewhere in the file.
            llms_txt = repo / "site/llms.txt"
            llms_txt.write_text(
                llms_txt.read_text(encoding="utf-8").replace(
                    f"Current release: v{ver} ",
                    f"Current release: v{stale} ",
                )
                + f"\n# unrelated mention v{ver}\n",
                encoding="utf-8",
            )

            errs = check_site.check_site(repo)
            self.assertTrue(
                any("llms.txt missing expected release declaration" in e for e in errs),
                errs,
            )
            self.assertTrue(
                any("Complete Technical Reference" in e for e in errs),
                errs,
            )
            self.assertTrue(
                any("Installation by Linux distribution" in e for e in errs),
                errs,
            )

    def test_wave2_feed_security_txt_and_search_index_drift_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            copy_minimal_repo(repo)
            ver = check_site.workspace_version(repo)

            (repo / "site/feed.xml").write_text(
                (repo / "site/feed.xml")
                .read_text(encoding="utf-8")
                .replace(f"v{ver}", "v0.0.0-stale"),
                encoding="utf-8",
            )
            (repo / "site/.well-known/security.txt").write_text(
                "Contact: mailto:test@example.com\n"
                "Expires: 2020-01-01T00:00:00Z\n"
                "Canonical: https://example.invalid/.well-known/security.txt\n"
                "Policy: https://example.invalid/security/\n",
                encoding="utf-8",
            )
            (repo / "site/search-index.js").write_text(
                (repo / "site/search-index.js")
                .read_text(encoding="utf-8")
                .replace('url: "/privacy/"', 'url: "/ghost/"'),
                encoding="utf-8",
            )
            (repo / "site/search.js").write_text(
                (repo / "site/search.js").read_text(encoding="utf-8")
                + "\ndocument.body.style.display = 'none';\n",
                encoding="utf-8",
            )
            (repo / "site/releases/index.html").write_text(
                (repo / "site/releases/index.html")
                .read_text(encoding="utf-8")
                .replace(f'id="v{ver}"', 'id="v0.0.0-old"'),
                encoding="utf-8",
            )

            errs = check_site.check_site(repo)
            self.assertTrue(any("feed.xml missing release entry" in e for e in errs), errs)
            self.assertTrue(any("security.txt Expires is in the past" in e for e in errs), errs)
            self.assertTrue(any("security.txt Canonical must be" in e for e in errs), errs)
            self.assertTrue(any("security.txt Policy must be" in e for e in errs), errs)
            self.assertTrue(any("search-index.js missing canonical page(s): https://irlume.org/privacy/" in e for e in errs), errs)
            self.assertTrue(any("search-index.js contains unknown page(s): https://irlume.org/ghost/" in e for e in errs), errs)
            self.assertTrue(any("site/search.js mutates element.style" in e for e in errs), errs)
            self.assertTrue(any('releases/index.html missing release anchor id="v' in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()

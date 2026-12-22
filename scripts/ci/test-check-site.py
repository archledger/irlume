#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Tests for scripts/ci/check-site.py and .github/workflows/pages.yml contract."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

try:
    import yaml
except ImportError:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        sys.exit("PyYAML is missing on the CI runner")
    yaml = None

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

    # Stub every repo doc path referenced by any HTML page under site/ or site/app.js.
    repo_refs: set[str] = set(
        check_site.REPO_BLOB_RE.findall((ROOT / "site/app.js").read_text(encoding="utf-8"))
    )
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
                ".nojekyll",
                "_headers",
                "robots.txt",
                "sitemap.xml",
                "index.html",
                "404.html",
                "compare/index.html",
                "hardware/index.html",
                "research/ir-photo-spoofing/index.html",
                "guides/tpm-keyring/index.html",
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
            scripts_dir.mkdir()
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
                .replace("docs/README.md", "docs/DOES_NOT_EXIST.md")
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


class PagesWorkflowContractTests(unittest.TestCase):
    @unittest.skipIf(yaml is None, "PyYAML not installed locally")
    def test_pages_workflow_security_and_shape(self) -> None:
        wf_path = ROOT / ".github/workflows/pages.yml"
        self.assertTrue(wf_path.is_file(), "Missing .github/workflows/pages.yml")
        data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))

        # YAML 1.1 loads bare `on:` as boolean True.
        triggers = data.get("on", data.get(True))
        self.assertIsInstance(triggers, dict)
        self.assertNotIn("pull_request", triggers)
        self.assertNotIn("pull_request_target", triggers)
        self.assertIn("push", triggers)
        self.assertEqual(triggers["push"]["branches"], ["main"])
        self.assertIn("docs/hardware/fleet-evidence.json", triggers["push"]["paths"])
        self.assertIn("workflow_dispatch", triggers)

        # Least-privilege top-level permissions.
        self.assertEqual(data.get("permissions"), {})

        # Pages concurrency preserves in-flight deploys.
        self.assertEqual(
            data.get("concurrency"),
            {"group": "pages", "cancel-in-progress": False},
        )

        jobs = data.get("jobs", {})
        self.assertEqual(set(jobs.keys()), {"build", "deploy"})

        # Build job: read-only, persist-credentials: false, stages via check-site.py,
        # and uploads hidden files so site/.nojekyll is preserved.
        build = jobs["build"]
        self.assertEqual(build.get("permissions"), {"contents": "read"})
        checkout_steps = [
            s for s in build["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")
        ]
        self.assertEqual(len(checkout_steps), 1)
        self.assertIs(checkout_steps[0].get("with", {}).get("persist-credentials"), False)
        self.assertFalse(
            any("configure-pages" in str(s.get("uses", "")) for s in build["steps"]),
            "Static build job should not call configure-pages without pages: read",
        )
        self.assertTrue(
            any("scripts/ci/check-site.py --build _site" in str(s.get("run", "")) for s in build["steps"])
        )
        upload_steps = [
            s for s in build["steps"] if str(s.get("uses", "")).startswith("actions/upload-pages-artifact@")
        ]
        self.assertEqual(len(upload_steps), 1)
        self.assertEqual(upload_steps[0].get("with", {}).get("path"), "_site")
        self.assertIs(upload_steps[0].get("with", {}).get("include-hidden-files"), True)

        # Deploy job: needs build, pages + id-token write, github-pages environment.
        deploy = jobs["deploy"]
        self.assertEqual(deploy.get("needs"), "build")
        self.assertEqual(deploy.get("permissions"), {"pages": "write", "id-token": "write"})
        self.assertEqual(deploy.get("environment", {}).get("name"), "github-pages")

        # Every parsed step `uses:` is pinned to a 40-char commit SHA, and no run: interpolates ${{.
        uses_refs: list[str] = []
        for job in jobs.values():
            for step in job.get("steps", []):
                uses = step.get("uses")
                if uses:
                    uses_refs.append(str(uses))
                    self.assertRegex(str(uses), r"@[0-9a-f]{40}$", f"Unpinned action: {uses}")
                run_cmd = str(step.get("run", ""))
                self.assertNotIn("${{", run_cmd)
        self.assertGreaterEqual(len(uses_refs), 3)


if __name__ == "__main__":
    unittest.main()

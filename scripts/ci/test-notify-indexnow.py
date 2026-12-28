#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Unit tests for scripts/ci/notify-indexnow.py."""

from __future__ import annotations

import email.message
import http.client
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
import urllib.error

SCRIPT_PATH = Path(__file__).resolve().parent / "notify-indexnow.py"
SPEC = importlib.util.spec_from_file_location("notify_indexnow", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class NotifyIndexNowTests(unittest.TestCase):
    def test_repo_site_key_and_sitemap_dry_run(self) -> None:
        key = MOD.discover_indexnow_key(MOD.ROOT / "site")
        self.assertRegex(key, r"^[0-9a-f]{32}$")
        xml_text = (MOD.ROOT / "site/sitemap.xml").read_text(encoding="utf-8")
        entries = MOD.parse_sitemap_entries(xml_text)
        urls = MOD.parse_sitemap_urls(xml_text)
        self.assertGreaterEqual(len(entries), 22)
        self.assertEqual([u for u, _ in entries], urls)
        self.assertTrue(all(lastmod is not None for _, lastmod in entries))
        payload = MOD.build_payload(key, urls)
        self.assertEqual(payload["host"], "irlume.org")
        self.assertEqual(payload["keyLocation"], f"https://irlume.org/{key}.txt")
        self.assertEqual(payload["urlList"], urls)

    def test_discover_key_rejects_mismatched_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            key = "a" * 32
            (site / f"{key}.txt").write_text("b" * 32, encoding="utf-8")
            with self.assertRaises(ValueError):
                MOD.discover_indexnow_key(site)

    def test_parse_sitemap_rejects_non_canonical_url(self) -> None:
        bad_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://example.com/</loc></url>"
            "</urlset>"
        )
        with self.assertRaises(ValueError):
            MOD.parse_sitemap_urls(bad_xml)

    def test_parse_sitemap_rejects_duplicate_url_and_wrong_root(self) -> None:
        dup_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://irlume.org/</loc><lastmod>2026-12-26</lastmod></url>"
            "<url><loc>https://irlume.org/</loc><lastmod>2026-12-26</lastmod></url>"
            "</urlset>"
        )
        with self.assertRaises(ValueError):
            MOD.parse_sitemap_entries(dup_xml)

        wrong_root = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"/>'
        )
        with self.assertRaises(ValueError):
            MOD.parse_sitemap_entries(wrong_root)

    def test_wait_for_live_site_retries_until_lastmod_and_urls_match(self) -> None:
        key = "35b19b2c02cd08fe44ce829af0ef3545"
        expected = [
            ("https://irlume.org/", "2026-12-26"),
            ("https://irlume.org/compare/", "2026-12-26"),
        ]
        stale_lastmod_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://irlume.org/</loc><lastmod>2026-12-25</lastmod></url>"
            "<url><loc>https://irlume.org/compare/</loc><lastmod>2026-12-25</lastmod></url>"
            "</urlset>"
        )
        extra_stale_url_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://irlume.org/</loc><lastmod>2026-12-26</lastmod></url>"
            "<url><loc>https://irlume.org/compare/</loc><lastmod>2026-12-26</lastmod></url>"
            "<url><loc>https://irlume.org/retired/</loc><lastmod>2026-12-25</lastmod></url>"
            "</urlset>"
        )
        synced_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://irlume.org/</loc><lastmod>2026-12-26</lastmod></url>"
            "<url><loc>https://irlume.org/compare/</loc><lastmod>2026-12-26</lastmod></url>"
            "</urlset>"
        )
        responses: list[object] = [
            stale_lastmod_xml,
            http.client.RemoteDisconnected("closed"),
            extra_stale_url_xml,
            synced_xml,
        ]
        state = {"sitemap": 0, "key_fetches": 0, "sleeps": [], "now": 0.0}

        def fake_fetch(url: str) -> str:
            if url.endswith("sitemap.xml"):
                idx = state["sitemap"]
                state["sitemap"] += 1
                item = responses[idx]
                if isinstance(item, Exception):
                    raise item
                return str(item)
            state["key_fetches"] += 1
            return key

        def fake_sleep(secs: float) -> None:
            state["sleeps"].append(secs)
            state["now"] += secs

        ready = MOD.wait_for_live_site(
            expected_entries=expected,
            key=key,
            timeout_secs=30,
            poll_secs=5,
            fetcher=fake_fetch,
            sleeper=fake_sleep,
            clock=lambda: state["now"],
        )
        self.assertTrue(ready)
        self.assertEqual(state["sitemap"], 4)
        self.assertEqual(state["key_fetches"], 1)
        self.assertEqual(state["sleeps"], [5.0, 5.0, 5.0])

    def test_wait_for_live_site_clamps_sleep_and_times_out_when_stale(self) -> None:
        key = "35b19b2c02cd08fe44ce829af0ef3545"
        expected = [("https://irlume.org/", "2026-12-26")]
        old_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://irlume.org/</loc><lastmod>2026-12-25</lastmod></url>"
            "</urlset>"
        )
        state = {"now": 0.0, "sleeps": []}

        def fake_sleep(secs: float) -> None:
            state["sleeps"].append(secs)
            state["now"] += secs

        ready = MOD.wait_for_live_site(
            expected_entries=expected,
            key=key,
            timeout_secs=12,
            poll_secs=5,
            fetcher=lambda url: old_xml if url.endswith("sitemap.xml") else key,
            sleeper=fake_sleep,
            clock=lambda: state["now"],
        )
        self.assertFalse(ready)
        self.assertEqual(state["sleeps"], [5.0, 5.0, 2.0])
        self.assertEqual(state["now"], 12.0)

    def test_wait_for_deploy_check_retries_until_cloudflare_pages_succeeds(self) -> None:
        sha = "a" * 40
        pages_app = {"slug": MOD.DEPLOY_CHECK_APP_SLUG}
        responses: list[object] = [
            {"check_runs": []},
            "not-a-dict",
            http.client.RemoteDisconnected("closed"),
            {
                "check_runs": [
                    {
                        "id": 1,
                        "name": MOD.DEPLOY_CHECK_NAME,
                        "app": {"slug": "github-actions"},
                        "status": "completed",
                        "conclusion": "success",
                    }
                ]
            },
            {
                "check_runs": [
                    {
                        "id": "malformed",
                        "name": MOD.DEPLOY_CHECK_NAME,
                        "app": pages_app,
                        "status": "in_progress",
                        "conclusion": None,
                    }
                ]
            },
            {
                "check_runs": [
                    {
                        "id": 10,
                        "name": MOD.DEPLOY_CHECK_NAME,
                        "app": pages_app,
                        "status": "completed",
                        "conclusion": "failure",
                    },
                    {
                        "id": 11,
                        "name": MOD.DEPLOY_CHECK_NAME,
                        "app": pages_app,
                        "status": "in_progress",
                        "conclusion": None,
                    },
                ]
            },
            {
                "check_runs": [
                    {
                        "id": 10,
                        "name": MOD.DEPLOY_CHECK_NAME,
                        "app": pages_app,
                        "status": "completed",
                        "conclusion": "failure",
                    },
                    {
                        "id": 11,
                        "name": MOD.DEPLOY_CHECK_NAME,
                        "app": pages_app,
                        "status": "completed",
                        "conclusion": "success",
                    },
                ]
            },
        ]
        state = {"calls": 0, "sleeps": [], "now": 0.0, "tokens": []}

        def fake_fetch(url: str, token: str | None = None) -> object:
            self.assertIn(f"/repos/archledger/irlume/commits/{sha}/check-runs?", url)
            self.assertIn("filter=latest", url)
            state["tokens"].append(token)
            idx = state["calls"]
            state["calls"] += 1
            item = responses[idx]
            if isinstance(item, Exception):
                raise item
            return item

        def fake_sleep(secs: float) -> None:
            state["sleeps"].append(secs)
            state["now"] += secs

        outcome, detail = MOD.wait_for_deploy_check(
            repo="archledger/irlume",
            commit_sha=sha,
            timeout_secs=60,
            poll_secs=5,
            token="test-token",
            fetcher=fake_fetch,
            sleeper=fake_sleep,
            clock=lambda: state["now"],
        )
        self.assertEqual(outcome, "ready")
        self.assertIn("11", detail)
        self.assertEqual(state["calls"], 7)
        self.assertEqual(len(state["sleeps"]), 6)
        self.assertEqual(state["tokens"], ["test-token"] * 7)

    def test_wait_for_deploy_check_fails_fast_on_deploy_failure_or_malformed_id(self) -> None:
        sha = "b" * 40
        state = {"sleeps": 0}

        def fake_fetch(_url: str, token: str | None = None) -> dict[str, object]:
            return {
                "check_runs": [
                    {
                        "id": "non-int",
                        "name": MOD.DEPLOY_CHECK_NAME,
                        "app": {"slug": MOD.DEPLOY_CHECK_APP_SLUG},
                        "status": "completed",
                        "conclusion": "failure",
                    }
                ]
            }

        outcome, detail = MOD.wait_for_deploy_check(
            repo="archledger/irlume",
            commit_sha=sha,
            timeout_secs=60,
            poll_secs=5,
            fetcher=fake_fetch,
            sleeper=lambda _s: state.__setitem__("sleeps", state["sleeps"] + 1),
            clock=lambda: 0.0,
        )
        self.assertEqual(outcome, "failed")
        self.assertIn("failure", detail)
        self.assertEqual(state["sleeps"], 0)

    def test_wait_for_deploy_check_http_error_classification_and_backoff(self) -> None:
        sha = "c" * 40

        for status_code, extra_headers in (
            (401, {}),
            (404, {}),
            (403, {"X-RateLimit-Remaining": "50"}),
        ):
            headers = email.message.Message()
            for k, v in extra_headers.items():
                headers[k] = v

            def fetch_fatal(
                url: str,
                token: str | None = None,
                *,
                code: int = status_code,
                hdrs: email.message.Message = headers,
            ) -> dict[str, object]:
                raise urllib.error.HTTPError(url, code, "Error", hdrs, io.BytesIO(b""))

            sleeps = {"count": 0}
            outcome, detail = MOD.wait_for_deploy_check(
                repo="archledger/irlume",
                commit_sha=sha,
                timeout_secs=30,
                poll_secs=5,
                fetcher=fetch_fatal,
                sleeper=lambda _s: sleeps.__setitem__("count", sleeps["count"] + 1),
                clock=lambda: 0.0,
            )
            self.assertEqual(outcome, "failed", f"expected fatal for HTTP {status_code}")
            self.assertIn(str(status_code), detail)
            self.assertEqual(sleeps["count"], 0)

        primary_rl = email.message.Message()
        primary_rl["X-RateLimit-Remaining"] = "0"
        secondary_rl = email.message.Message()
        secondary_rl["X-RateLimit-Remaining"] = "42"
        secondary_rl["Retry-After"] = "12"
        too_many = email.message.Message()
        too_many["Retry-After"] = "8"
        plain_503 = email.message.Message()

        state = {"calls": 0, "now": 0.0, "sleeps": []}

        def fetch_transient_then_ok(url: str, token: str | None = None) -> dict[str, object]:
            state["calls"] += 1
            if state["calls"] == 1:
                raise urllib.error.HTTPError(url, 403, "Primary RL", primary_rl, io.BytesIO(b""))
            if state["calls"] == 2:
                raise urllib.error.HTTPError(url, 403, "Secondary RL", secondary_rl, io.BytesIO(b""))
            if state["calls"] == 3:
                raise urllib.error.HTTPError(url, 429, "Too Many", too_many, io.BytesIO(b""))
            if state["calls"] == 4:
                raise urllib.error.HTTPError(url, 503, "Unavailable", plain_503, io.BytesIO(b""))
            return {
                "check_runs": [
                    {
                        "id": 7,
                        "name": MOD.DEPLOY_CHECK_NAME,
                        "app": {"slug": MOD.DEPLOY_CHECK_APP_SLUG},
                        "status": "completed",
                        "conclusion": "success",
                    }
                ]
            }

        def fake_sleep(secs: float) -> None:
            state["sleeps"].append(secs)
            state["now"] += secs

        outcome, _detail = MOD.wait_for_deploy_check(
            repo="archledger/irlume",
            commit_sha=sha,
            timeout_secs=60,
            poll_secs=5,
            fetcher=fetch_transient_then_ok,
            sleeper=fake_sleep,
            clock=lambda: state["now"],
        )
        self.assertEqual(outcome, "ready")
        self.assertEqual(state["calls"], 5)
        self.assertEqual(state["sleeps"], [5.0, 12.0, 8.0, 5.0])

    def test_wait_for_deploy_check_times_out_clamped(self) -> None:
        sha = "d" * 40
        state = {"now": 0.0, "sleeps": []}

        def fake_sleep(secs: float) -> None:
            state["sleeps"].append(secs)
            state["now"] += secs

        outcome, detail = MOD.wait_for_deploy_check(
            repo="archledger/irlume",
            commit_sha=sha,
            timeout_secs=11,
            poll_secs=5,
            fetcher=lambda _u, token=None: {"check_runs": []},
            sleeper=fake_sleep,
            clock=lambda: state["now"],
        )
        self.assertEqual(outcome, "timeout")
        self.assertIn(sha[:12], detail)
        self.assertEqual(state["sleeps"], [5.0, 5.0, 1.0])
        self.assertEqual(state["now"], 11.0)

    def test_wait_for_deploy_check_rejects_invalid_repo_or_sha(self) -> None:
        for bad_repo in (
            "invalid-repo",
            "../..",
            "archledger/..",
            "archledger/.",
            "./irlume",
            "-archledger/irlume",
            "archledger/irlume/extra",
        ):
            with self.assertRaises(ValueError, msg=f"expected reject for {bad_repo!r}"):
                MOD.wait_for_deploy_check(bad_repo, "a" * 40, 5, 1)
        with self.assertRaises(ValueError):
            MOD.wait_for_deploy_check("archledger/irlume", "not-a-sha", 5, 1)

    def test_main_validates_paired_args_and_aborts_on_deploy_failure(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            MOD.main(["--github-repo", "archledger/irlume", "--dry-run"])
        self.assertEqual(ctx.exception.code, 2)

        with self.assertRaises(SystemExit) as ctx:
            MOD.main(["--github-repo", "archledger/..", "--commit-sha", "a" * 40, "--dry-run"])
        self.assertEqual(ctx.exception.code, 2)

        with (
            mock.patch.object(MOD, "wait_for_deploy_check", return_value=("failed", "boom")) as deploy_mock,
            mock.patch.object(MOD, "wait_for_live_site") as live_mock,
            mock.patch.object(MOD, "submit_indexnow") as submit_mock,
        ):
            rc = MOD.main(
                [
                    "--github-repo",
                    "archledger/irlume",
                    "--commit-sha",
                    "a" * 40,
                    "--wait-seconds",
                    "30",
                    "--poll-seconds",
                    "5",
                ]
            )
            self.assertEqual(rc, 1)
            deploy_mock.assert_called_once()
            live_mock.assert_not_called()
            submit_mock.assert_not_called()

    def test_select_urls_for_changed_files_scopes_pages_and_handles_shared_files(self) -> None:
        sitemap_urls = [
            "https://irlume.org/",
            "https://irlume.org/docs/",
            "https://irlume.org/compare/",
            "https://irlume.org/guides/desktops/",
            "https://irlume.org/research/uvc-ir-emitters/",
        ]

        # Single-page edit alongside sitemap/llms metadata submits only that page.
        self.assertEqual(
            MOD.select_urls_for_changed_files(
                [
                    "site/compare/index.html",
                    "site/sitemap.xml",
                    "site/llms-full.txt",
                    "README.md",
                ],
                sitemap_urls,
            ),
            ["https://irlume.org/compare/"],
        )

        # Multiple page edits preserve sitemap order and deduplicate homepage assets.
        self.assertEqual(
            MOD.select_urls_for_changed_files(
                [
                    "site/research/uvc-ir-emitters/index.html",
                    "docs/assets/irlume-demo.gif",
                    "site/assets/tui-step-overview.png",
                    "site/search-index.js",
                    "./site/guides/desktops/index.html",
                ],
                sitemap_urls,
            ),
            [
                "https://irlume.org/",
                "https://irlume.org/docs/",
                "https://irlume.org/guides/desktops/",
                "https://irlume.org/research/uvc-ir-emitters/",
            ],
        )

        # Shared CSS/JS/OG/header/unknown assets or None diff fall back to all URLs.
        for trigger in (
            None,
            ["site/style.css"],
            ["site/app.js"],
            ["site/_headers"],
            ["site/assets/og-card.png"],
            ["site/assets/new-shared-banner.png"],
        ):
            self.assertEqual(
                MOD.select_urls_for_changed_files(trigger, sitemap_urls),
                sitemap_urls,
                f"expected full sitemap fallback for {trigger!r}",
            )

        # Metadata-only edits (or removed/non-sitemap pages) yield an empty list.
        self.assertEqual(
            MOD.select_urls_for_changed_files(
                [
                    "site/.well-known/security.txt",
                    "site/llms.txt",
                    "site/feed.xml",
                    "site/404.html",
                    "site/deleted-page/index.html",
                ],
                sitemap_urls,
            ),
            [],
        )

    def test_git_changed_files_single_range_and_missing_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = {
                "GIT_AUTHOR_NAME": "Test User",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test User",
                "GIT_COMMITTER_EMAIL": "test@example.com",
                "PATH": "/usr/bin:/bin",
            }

            git_bin = shutil.which("git")
            assert git_bin is not None

            def git(*args: str) -> str:
                proc = subprocess.run(
                    [git_bin, *args],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                return proc.stdout.strip()

            git("init", "-q")
            (repo / "site/compare").mkdir(parents=True)
            (repo / "site/index.html").write_text("v1\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-q", "-m", "initial")
            sha1 = git("rev-parse", "HEAD")

            # Root commit has no parent -> returns None (safe full-sitemap fallback).
            self.assertIsNone(MOD.git_changed_files(repo, sha1))

            (repo / "site/compare/index.html").write_text("v1\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-q", "-m", "add compare")
            sha2 = git("rev-parse", "HEAD")

            (repo / "site/index.html").write_text("v2\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-q", "-m", "update home")
            sha3 = git("rev-parse", "HEAD")

            # Tip commit only (no base_sha): sees only site/index.html.
            self.assertEqual(MOD.git_changed_files(repo, sha3), ["site/index.html"])
            # All-zero base SHA behaves like single-commit tip lookup.
            self.assertEqual(
                MOD.git_changed_files(repo, sha3, MOD.ZERO_COMMIT_SHA),
                ["site/index.html"],
            )
            # Explicit multi-commit range sha1..sha3 sees both changed files.
            self.assertEqual(
                sorted(MOD.git_changed_files(repo, sha3, sha1, require_ancestor=True) or []),
                ["site/compare/index.html", "site/index.html"],
            )
            # Non-ancestor base commit fails closed when require_ancestor=True.
            self.assertIsNone(
                MOD.git_changed_files(repo, sha1, sha3, require_ancestor=True)
            )
            # Missing base commit (shallow clone exceeding fetch-depth) returns None.
            self.assertIsNone(MOD.git_changed_files(repo, sha3, "f" * 40))

    def test_find_last_successful_workflow_sha_selects_newest_prior_run(self) -> None:
        current = "c" * 40
        older = "a" * 40
        newer = "b" * 40

        def fake_fetch(url: str, token: str | None = None) -> dict[str, object]:
            self.assertIn("/repos/archledger/irlume/actions/workflows/indexnow.yml/runs?", url)
            self.assertIn("branch=main", url)
            self.assertIn("status=success", url)
            self.assertEqual(token, "tok")
            return {
                "workflow_runs": [
                    {
                        "id": 30,
                        "status": "completed",
                        "conclusion": "success",
                        "head_sha": current,
                    },
                    {
                        "id": 25,
                        "status": "completed",
                        "conclusion": "failure",
                        "head_sha": "d" * 40,
                    },
                    {
                        "id": 10,
                        "status": "completed",
                        "conclusion": "success",
                        "head_sha": older,
                    },
                    {
                        "id": 20,
                        "status": "completed",
                        "conclusion": "success",
                        "head_sha": newer,
                    },
                ]
            }

        self.assertEqual(
            MOD.find_last_successful_workflow_sha(
                "archledger/irlume",
                "indexnow.yml",
                "main",
                current,
                token="tok",
                fetcher=fake_fetch,
            ),
            newer,
        )

        # Transient API error or no prior successful run returns None.
        def failing_fetch(url: str, token: str | None = None) -> dict[str, object]:
            raise urllib.error.HTTPError(url, 503, "Unavailable", email.message.Message(), io.BytesIO(b""))

        self.assertIsNone(
            MOD.find_last_successful_workflow_sha(
                "archledger/irlume",
                "indexnow.yml",
                "main",
                current,
                fetcher=failing_fetch,
            )
        )
        self.assertIsNone(
            MOD.find_last_successful_workflow_sha(
                "archledger/irlume",
                "indexnow.yml",
                "main",
                current,
                fetcher=lambda _u, token=None: {"workflow_runs": []},
            )
        )

    def test_main_changed_files_dry_run_skip_and_fallback(self) -> None:
        # Changed single page submits only that URL.
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = MOD.main(
                [
                    "--changed-files",
                    "site/compare/index.html",
                    "site/sitemap.xml",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["urlList"], ["https://irlume.org/compare/"])

        # Metadata-only change skips deploy wait and IndexNow cleanly.
        with (
            mock.patch.object(MOD, "wait_for_deploy_check") as deploy_mock,
            mock.patch.object(MOD, "wait_for_live_site") as live_mock,
            mock.patch.object(MOD, "submit_indexnow") as submit_mock,
        ):
            rc = MOD.main(
                [
                    "--github-repo",
                    "archledger/irlume",
                    "--commit-sha",
                    "a" * 40,
                    "--changed-files",
                    "site/.well-known/security.txt",
                ]
            )
            self.assertEqual(rc, 0)
            deploy_mock.assert_not_called()
            live_mock.assert_not_called()
            submit_mock.assert_not_called()

        # Unavailable git diff falls back to all sitemap URLs.
        buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            mock.patch.object(MOD, "git_changed_files", return_value=None),
            mock.patch("sys.stdout", buf),
            mock.patch("sys.stderr", err_buf),
        ):
            rc = MOD.main(
                [
                    "--github-repo",
                    "archledger/irlume",
                    "--commit-sha",
                    "a" * 40,
                    "--changed-only",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("falling back to all", err_buf.getvalue())
        payload = json.loads(buf.getvalue())
        self.assertGreaterEqual(len(payload["urlList"]), 22)

        # Invalid --base-sha or --base-sha without --changed-only exits 2.
        with self.assertRaises(SystemExit) as ctx:
            MOD.main(["--base-sha", "a" * 40, "--dry-run"])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit) as ctx:
            MOD.main(["--changed-only", "--base-sha", "not-a-sha", "--dry-run"])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit) as ctx:
            MOD.main(["--changed-only", "--commit-sha", "not-a-sha", "--dry-run"])
        self.assertEqual(ctx.exception.code, 2)

        # --changed-only accepts --commit-sha without --github-repo.
        buf = io.StringIO()
        with (
            mock.patch.object(
                MOD, "git_changed_files", return_value=["site/guides/desktops/index.html"]
            ) as git_mock,
            mock.patch("sys.stdout", buf),
        ):
            rc = MOD.main(["--changed-only", "--commit-sha", "e" * 40, "--dry-run"])
        self.assertEqual(rc, 0)
        git_mock.assert_called_once_with(MOD.ROOT, "e" * 40, None, require_ancestor=False)
        self.assertEqual(
            json.loads(buf.getvalue())["urlList"],
            ["https://irlume.org/guides/desktops/"],
        )

        # --changed-files implies changed-only mode even when paired with --commit-sha alone.
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = MOD.main(
                [
                    "--commit-sha",
                    "e" * 40,
                    "--changed-files",
                    "site/compare/index.html",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(
            json.loads(buf.getvalue())["urlList"],
            ["https://irlume.org/compare/"],
        )

        # --since-last-success-workflow diffs from the last successful workflow SHA
        # (recovering superseded/failed pushes) and falls back to all URLs if unknown.
        with (
            mock.patch.object(
                MOD, "find_last_successful_workflow_sha", return_value="1" * 40
            ) as last_ok_mock,
            mock.patch.object(
                MOD,
                "git_changed_files",
                return_value=["site/compare/index.html", "site/hardware/index.html"],
            ) as git_mock,
            mock.patch.object(MOD, "submit_indexnow", return_value=(200, "")) as submit_mock,
        ):
            rc = MOD.main(
                [
                    "--github-repo",
                    "archledger/irlume",
                    "--commit-sha",
                    "3" * 40,
                    "--base-sha",
                    "2" * 40,
                    "--changed-only",
                    "--since-last-success-workflow",
                    "indexnow.yml",
                    "--skip-wait",
                ]
            )
            self.assertEqual(rc, 0)
            last_ok_mock.assert_called_once()
            git_mock.assert_called_once_with(
                MOD.ROOT, "3" * 40, "1" * 40, require_ancestor=True
            )
            submitted = submit_mock.call_args[0][0]
            self.assertEqual(
                submitted["urlList"],
                ["https://irlume.org/compare/", "https://irlume.org/hardware/"],
            )

        err_buf = io.StringIO()
        with (
            mock.patch.object(MOD, "find_last_successful_workflow_sha", return_value=None),
            mock.patch.object(MOD, "submit_indexnow", return_value=(200, "")) as submit_mock,
            mock.patch("sys.stderr", err_buf),
        ):
            rc = MOD.main(
                [
                    "--github-repo",
                    "archledger/irlume",
                    "--commit-sha",
                    "3" * 40,
                    "--base-sha",
                    "2" * 40,
                    "--changed-only",
                    "--since-last-success-workflow",
                    "indexnow.yml",
                    "--skip-wait",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertIn("falling back to all", err_buf.getvalue())
            self.assertGreaterEqual(len(submit_mock.call_args[0][0]["urlList"]), 22)

    def test_workflow_passes_commit_sha_and_least_privilege_permissions(self) -> None:
        workflow = (MOD.ROOT / ".github/workflows/indexnow.yml").read_text(encoding="utf-8")
        self.assertIn("permissions: {}", workflow)
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertIn("contents: read", workflow)
        self.assertIn("checks: read", workflow)
        self.assertIn("actions: read", workflow)
        self.assertIn("fetch-depth: 20", workflow)
        self.assertIn("GH_TOKEN: ${{ github.token }}", workflow)
        self.assertIn("EVENT_NAME: ${{ github.event_name }}", workflow)
        self.assertIn("--changed-only --since-last-success-workflow indexnow.yml", workflow)
        self.assertIn('--github-repo "$GITHUB_REPOSITORY"', workflow)
        self.assertIn('--commit-sha "$GITHUB_SHA"', workflow)


if __name__ == "__main__":
    unittest.main()

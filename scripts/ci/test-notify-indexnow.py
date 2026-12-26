#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Unit tests for scripts/ci/notify-indexnow.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

SCRIPT_PATH = Path(__file__).resolve().parent / "notify-indexnow.py"
SPEC = importlib.util.spec_from_file_location("notify_indexnow", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class NotifyIndexNowTests(unittest.TestCase):
    def test_repo_site_key_and_sitemap_dry_run(self) -> None:
        key = MOD.discover_indexnow_key(MOD.ROOT / "site")
        self.assertRegex(key, r"^[0-9a-f]{32}$")
        urls = MOD.parse_sitemap_urls(
            (MOD.ROOT / "site/sitemap.xml").read_text(encoding="utf-8")
        )
        self.assertGreaterEqual(len(urls), 22)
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

    def test_wait_for_live_site_retries_until_synced(self) -> None:
        key = "35b19b2c02cd08fe44ce829af0ef3545"
        expected = ["https://irlume.org/", "https://irlume.org/compare/"]
        old_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://irlume.org/</loc></url>"
            "</urlset>"
        )
        new_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://irlume.org/</loc></url>"
            "<url><loc>https://irlume.org/compare/</loc></url>"
            "</urlset>"
        )
        calls = {"sitemap": 0, "sleeps": 0}

        def fake_fetch(url: str) -> str:
            if url.endswith("sitemap.xml"):
                calls["sitemap"] += 1
                return old_xml if calls["sitemap"] == 1 else new_xml
            return key

        def fake_sleep(_secs: int) -> None:
            calls["sleeps"] += 1

        ready = MOD.wait_for_live_site(
            expected_urls=expected,
            key=key,
            timeout_secs=30,
            poll_secs=1,
            fetcher=fake_fetch,
            sleeper=fake_sleep,
        )
        self.assertTrue(ready)
        self.assertEqual(calls["sitemap"], 2)
        self.assertEqual(calls["sleeps"], 1)


if __name__ == "__main__":
    unittest.main()

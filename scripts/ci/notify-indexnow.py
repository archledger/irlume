#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Submit canonical https://irlume.org/ sitemap URLs to IndexNow after deploy.

Reads the public IndexNow verification key and canonical `<loc>` entries from
`site/`, optionally waits for live https://irlume.org/sitemap.xml to serve all
expected URLs (avoiding premature pings while Cloudflare Pages is still
deploying), and posts the batch to https://api.indexnow.org/indexnow.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
SITEMAP_NS = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
HOST = "irlume.org"
CANONICAL_PREFIX = f"https://{HOST}/"
INDEXNOW_ENDPOINT = "https://api.indexnow.org/indexnow"
USER_AGENT = "irlume-indexnow-ci/1.0 (+https://irlume.org/)"
KEY_RE = re.compile(r"^[0-9a-f]{32}$")


def discover_indexnow_key(site_dir: Path) -> str:
    """Locate the single 32-char lowercase hex IndexNow key file in site/."""
    matches = sorted(
        p for p in site_dir.glob("*.txt")
        if KEY_RE.fullmatch(p.stem)
    )
    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly 1 IndexNow key file in {site_dir}, found {len(matches)}"
        )
    key_file = matches[0]
    content = key_file.read_text(encoding="utf-8").strip()
    if content != key_file.stem:
        raise ValueError(
            f"IndexNow key file {key_file.name} content does not match filename"
        )
    return content


def parse_sitemap_urls(xml_text: str) -> list[str]:
    """Extract sorted, unique canonical https://irlume.org/... URLs from sitemap XML."""
    tree = ET.fromstring(xml_text)
    urls: list[str] = []
    seen: set[str] = set()
    for el in tree.findall("sm:url/sm:loc", SITEMAP_NS):
        url = (el.text or "").strip()
        if not url.startswith(CANONICAL_PREFIX):
            raise ValueError(f"Non-canonical sitemap URL: {url!r}")
        if url not in seen:
            seen.add(url)
            urls.append(url)
    if not urls:
        raise ValueError("Sitemap contains no <loc> URLs")
    return urls


def build_payload(key: str, urls: list[str]) -> dict[str, object]:
    """Construct the standard IndexNow JSON batch payload."""
    if not KEY_RE.fullmatch(key):
        raise ValueError(f"Invalid IndexNow key format: {key!r}")
    if not urls:
        raise ValueError("IndexNow urlList must not be empty")
    return {
        "host": HOST,
        "key": key,
        "keyLocation": f"{CANONICAL_PREFIX}{key}.txt",
        "urlList": urls,
    }


def _http_get_text(url: str, timeout: float = 20.0) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/xml, text/plain, */*"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8")


def wait_for_live_site(
    expected_urls: list[str],
    key: str,
    timeout_secs: int,
    poll_secs: int,
    fetcher=_http_get_text,
    sleeper=time.sleep,
) -> bool:
    """Poll live sitemap.xml and key file until Cloudflare Pages serves all expected URLs."""
    expected_set = set(expected_urls)
    deadline = time.monotonic() + max(timeout_secs, 0)
    sitemap_url = f"{CANONICAL_PREFIX}sitemap.xml"
    key_url = f"{CANONICAL_PREFIX}{key}.txt"

    while True:
        try:
            live_sitemap = parse_sitemap_urls(fetcher(sitemap_url))
            live_key = fetcher(key_url).strip()
            if expected_set.issubset(set(live_sitemap)) and live_key == key:
                return True
        except (urllib.error.URLError, TimeoutError, ValueError, ET.ParseError):
            pass

        if time.monotonic() >= deadline:
            return False
        sleeper(max(poll_secs, 1))


def submit_indexnow(
    payload: dict[str, object],
    endpoint: str = INDEXNOW_ENDPOINT,
    timeout: float = 20.0,
) -> tuple[int, str]:
    """POST the IndexNow JSON payload and return (status_code, response_body)."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode("utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Submit irlume.org URLs to IndexNow.")
    parser.add_argument(
        "--site-dir",
        type=Path,
        default=ROOT / "site",
        help="Path to the site/ directory (default: repo site/).",
    )
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=180,
        help="Maximum seconds to wait for live Cloudflare Pages sitemap sync (default: 180).",
    )
    parser.add_argument(
        "--poll-seconds",
        type=int,
        default=15,
        help="Interval between live sitemap polls in seconds (default: 15).",
    )
    parser.add_argument(
        "--skip-wait",
        action="store_true",
        help="Skip polling live https://irlume.org/sitemap.xml before submitting.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the IndexNow JSON payload and exit without making network calls.",
    )
    args = parser.parse_args(argv)

    key = discover_indexnow_key(args.site_dir)
    urls = parse_sitemap_urls((args.site_dir / "sitemap.xml").read_text(encoding="utf-8"))
    payload = build_payload(key, urls)

    if args.dry_run:
        print(json.dumps(payload, indent=2))
        return 0

    if not args.skip_wait:
        ready = wait_for_live_site(
            expected_urls=urls,
            key=key,
            timeout_secs=args.wait_seconds,
            poll_secs=args.poll_seconds,
        )
        if not ready:
            print(
                f"ERROR: live {CANONICAL_PREFIX}sitemap.xml did not publish all "
                f"{len(urls)} URLs within {args.wait_seconds}s",
                file=sys.stderr,
            )
            return 1

    try:
        status, resp_body = submit_indexnow(payload)
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        print(f"ERROR: IndexNow returned HTTP {exc.code}: {err_body}", file=sys.stderr)
        return 1

    if status not in (200, 202):
        print(f"ERROR: unexpected IndexNow HTTP status {status}: {resp_body}", file=sys.stderr)
        return 1

    print(f"OK: IndexNow accepted {len(urls)} URLs (HTTP {status})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

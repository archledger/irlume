#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Submit canonical https://irlume.org/ sitemap URLs to IndexNow after deploy.

Reads the public IndexNow verification key and canonical `<loc>` / `<lastmod>`
entries from `site/`, optionally narrows the batch to only canonical URLs
affected by the pushed commit diff (`--changed-only`, falling back to all
sitemap URLs on shared asset/header/script changes, manual runs, or unavailable
git history), optionally waits for the pushed commit's Cloudflare Pages
deployment check run to succeed and for live https://irlume.org/sitemap.xml to
serve the exact expected sitemap entries (avoiding premature pings while
Cloudflare Pages is still deploying), and posts the batch to
https://api.indexnow.org/indexnow.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
SITEMAP_NS = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
URLSET_TAG = f"{{{SITEMAP_NS['sm']}}}urlset"
HOST = "irlume.org"
CANONICAL_PREFIX = f"https://{HOST}/"
INDEXNOW_ENDPOINT = "https://api.indexnow.org/indexnow"
GITHUB_API_BASE = "https://api.github.com"
DEPLOY_CHECK_NAME = "Cloudflare Pages"
DEPLOY_CHECK_APP_SLUG = "cloudflare-workers-and-pages"
USER_AGENT = "irlume-indexnow-ci/1.0 (+https://irlume.org/)"
MAX_RESPONSE_BYTES = 1024 * 1024
MIN_LIVE_PROPAGATION_SECS = 60
KEY_RE = re.compile(r"^[0-9a-f]{32}$")
GITHUB_REPO_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/(?!\.\.?$)[A-Za-z0-9_.-]+$"
)
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
WORKFLOW_FILE_RE = re.compile(r"^[A-Za-z0-9._-]+\.ya?ml$")
BRANCH_NAME_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
ZERO_COMMIT_SHA = "0" * 40
SHARED_SITE_FILES = frozenset(
    {
        "site/style.css",
        "site/noscript.css",
        "site/app.js",
        "site/theme-init.js",
        "site/robots.txt",
        "site/_headers",
        "site/favicon.ico",
        "site/favicon.svg",
        "site/assets/og-card.png",
    }
)
DOCS_SEARCH_FILES = frozenset(
    {
        "site/search.js",
        "site/search-index.js",
    }
)
HOMEPAGE_ONLY_FILES = frozenset(
    {
        "docs/assets/irlume-demo.gif",
    }
)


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


def parse_sitemap_entries(xml_text: str) -> list[tuple[str, str | None]]:
    """Extract canonical (loc, lastmod) pairs from sitemap XML in document order."""
    tree = ET.fromstring(xml_text)
    if tree.tag != URLSET_TAG:
        raise ValueError(f"Unexpected sitemap root element: {tree.tag!r}")
    entries: list[tuple[str, str | None]] = []
    seen: set[str] = set()
    for url_el in tree.findall("sm:url", SITEMAP_NS):
        loc_els = url_el.findall("sm:loc", SITEMAP_NS)
        if len(loc_els) != 1:
            raise ValueError(f"Expected exactly 1 <loc> per <url>, found {len(loc_els)}")
        url = (loc_els[0].text or "").strip()
        if not url.startswith(CANONICAL_PREFIX):
            raise ValueError(f"Non-canonical sitemap URL: {url!r}")
        if url in seen:
            raise ValueError(f"Duplicate sitemap URL: {url!r}")
        seen.add(url)
        lastmod_els = url_el.findall("sm:lastmod", SITEMAP_NS)
        if len(lastmod_els) > 1:
            raise ValueError(f"Duplicate <lastmod> for sitemap URL: {url!r}")
        lastmod = (lastmod_els[0].text or "").strip() if lastmod_els else ""
        entries.append((url, lastmod or None))
    if not entries:
        raise ValueError("Sitemap contains no <loc> URLs")
    return entries


def parse_sitemap_urls(xml_text: str) -> list[str]:
    """Extract canonical https://irlume.org/... URLs from sitemap XML in document order."""
    return [url for url, _ in parse_sitemap_entries(xml_text)]


_ALL_URLS = object()


def _classify_changed_path(raw: str, sitemap_set: set[str]) -> str | object | None:
    """Map one changed repo path to a canonical URL, `_ALL_URLS`, or `None`."""
    path = raw.replace("\\", "/").strip()
    while path.startswith("./"):
        path = path[2:]
    if not path:
        return None

    if path in SHARED_SITE_FILES:
        return _ALL_URLS
    if path in DOCS_SEARCH_FILES:
        docs_url = f"{CANONICAL_PREFIX}docs/"
        return docs_url if docs_url in sitemap_set else None
    if path == "site/index.html" or path in HOMEPAGE_ONLY_FILES or (
        path.startswith("site/assets/tui-") and path.endswith(".png")
    ):
        return CANONICAL_PREFIX if CANONICAL_PREFIX in sitemap_set else None
    if path.startswith("site/assets/"):
        return _ALL_URLS
    if path.startswith("site/") and path.endswith("/index.html"):
        rel_dir = path[len("site/") : -len("index.html")]
        url = f"{CANONICAL_PREFIX}{rel_dir}"
        return url if url in sitemap_set else None
    return None


def select_urls_for_changed_files(
    changed_files: list[str] | None,
    sitemap_urls: list[str],
) -> list[str]:
    """Map changed repo paths to affected canonical sitemap URLs in document order.

    Returns all sitemap URLs when `changed_files` is `None` (diff unavailable) or
    when a shared site-wide file (CSS, global JS, headers, robots, icons, OG card,
    or a non-TUI asset) changed. Metadata-only files (sitemap.xml, feed.xml,
    llms*.txt, security.txt, 404.html, IndexNow key) do not force re-submitting
    unchanged canonical HTML pages.
    """
    if changed_files is None:
        return list(sitemap_urls)

    sitemap_set = set(sitemap_urls)
    selected: set[str] = set()
    for raw in changed_files:
        mapped = _classify_changed_path(raw, sitemap_set)
        if mapped is _ALL_URLS:
            return list(sitemap_urls)
        if isinstance(mapped, str):
            selected.add(mapped)

    return [url for url in sitemap_urls if url in selected]


def _run_git(repo_root: Path, git_args: list[str]) -> subprocess.CompletedProcess[bytes] | None:
    git_bin = shutil.which("git")
    if not git_bin:
        return None
    try:
        return subprocess.run(
            [git_bin, *git_args],
            cwd=repo_root,
            capture_output=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def git_changed_files(
    repo_root: Path,
    commit_sha: str,
    base_sha: str | None = None,
    require_ancestor: bool = False,
) -> list[str] | None:
    """Return repo-relative paths changed in commit_sha (or base_sha..commit_sha).

    Returns `None` when git history is unavailable (for example, a shallow clone
    missing `base_sha`, a non-ancestor `base_sha` when `require_ancestor=True`,
    or a root commit without a parent) so callers can safely fall back to
    submitting all sitemap URLs.
    """
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        raise ValueError(f"Invalid 40-character commit SHA: {commit_sha!r}")

    clean_base = (base_sha or "").strip()
    if clean_base == ZERO_COMMIT_SHA:
        clean_base = ""
    if clean_base and not COMMIT_SHA_RE.fullmatch(clean_base):
        raise ValueError(f"Invalid 40-character base SHA: {clean_base!r}")

    head_ok = _run_git(repo_root, ["cat-file", "-e", f"{commit_sha}^{{commit}}"])
    if head_ok is None or head_ok.returncode != 0:
        return None

    if clean_base:
        base_ok = _run_git(repo_root, ["cat-file", "-e", f"{clean_base}^{{commit}}"])
        if base_ok is None or base_ok.returncode != 0:
            return None
        if require_ancestor:
            anc = _run_git(repo_root, ["merge-base", "--is-ancestor", clean_base, commit_sha])
            if anc is None or anc.returncode != 0:
                return None
        proc = _run_git(
            repo_root,
            ["diff", "--no-renames", "--name-only", "-z", clean_base, commit_sha, "--"],
        )
    else:
        parent_ok = _run_git(repo_root, ["rev-parse", "--verify", "--quiet", f"{commit_sha}^"])
        if parent_ok is None or parent_ok.returncode != 0:
            return None
        proc = _run_git(
            repo_root,
            [
                "diff-tree",
                "--no-renames",
                "--no-commit-id",
                "--name-only",
                "-r",
                "-m",
                "--first-parent",
                "-z",
                commit_sha,
                "--",
            ],
        )

    if proc is None or proc.returncode != 0:
        return None

    decoded = proc.stdout.decode("utf-8", errors="surrogateescape")
    return [entry for entry in decoded.split("\x00") if entry]


def find_last_successful_workflow_sha(
    repo: str,
    workflow_file: str,
    branch: str,
    exclude_sha: str,
    token: str | None = None,
    fetcher=None,
) -> str | None:
    """Return the head_sha of the newest successful run for `workflow_file` on `branch`.

    Excludes `exclude_sha` (the commit currently being deployed) and returns
    `None` if the API cannot be queried or no prior successful run exists so the
    caller can safely fall back to submitting all sitemap URLs.
    """
    if not GITHUB_REPO_RE.fullmatch(repo):
        raise ValueError(f"Invalid GitHub repository slug: {repo!r}")
    if not WORKFLOW_FILE_RE.fullmatch(workflow_file):
        raise ValueError(f"Invalid workflow filename: {workflow_file!r}")
    if not BRANCH_NAME_RE.fullmatch(branch):
        raise ValueError(f"Invalid branch name: {branch!r}")
    if not COMMIT_SHA_RE.fullmatch(exclude_sha):
        raise ValueError(f"Invalid 40-character commit SHA: {exclude_sha!r}")

    http_fetch = fetcher or _http_get_json
    query = urllib.parse.urlencode(
        {"branch": branch, "status": "success", "per_page": "10"}
    )
    url = (
        f"{GITHUB_API_BASE}/repos/{repo}/actions/workflows/"
        f"{urllib.parse.quote(workflow_file, safe='')}/runs?{query}"
    )
    try:
        data = http_fetch(url, token=token)
    except urllib.error.HTTPError as exc:
        exc.close()
        return None
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
        return None

    runs = data.get("workflow_runs", []) if isinstance(data, dict) else []
    if not isinstance(runs, list):
        return None

    exclude_lower = exclude_sha.lower()
    candidates: list[dict[str, object]] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        if run.get("status") != "completed" or run.get("conclusion") != "success":
            continue
        head_sha = run.get("head_sha")
        if (
            isinstance(head_sha, str)
            and COMMIT_SHA_RE.fullmatch(head_sha)
            and head_sha.lower() != exclude_lower
        ):
            candidates.append(run)

    if not candidates:
        return None

    latest = max(candidates, key=_safe_run_id)
    return str(latest["head_sha"]).lower()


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


def _read_bounded(resp: http.client.HTTPResponse, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"HTTP response exceeded {max_bytes} bytes")
    return data


def _http_get_text(url: str, timeout: float = 20.0) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/xml, text/plain, */*"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return _read_bounded(resp).decode("utf-8")


def _http_get_json(url: str, token: str | None = None, timeout: float = 20.0) -> dict[str, object]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(_read_bounded(resp).decode("utf-8"))


def _safe_run_id(run: dict[str, object]) -> int:
    raw = run.get("id")
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    return 0


def _parse_retry_after(raw: str | None) -> float | None:
    if not raw:
        return None
    stripped = raw.strip()
    if not (stripped.isascii() and stripped.isdigit()):
        return None
    value = int(stripped)
    return float(value) if value > 0 else None


def wait_for_deploy_check(
    repo: str,
    commit_sha: str,
    timeout_secs: float,
    poll_secs: int,
    check_name: str = DEPLOY_CHECK_NAME,
    app_slug: str = DEPLOY_CHECK_APP_SLUG,
    token: str | None = None,
    fetcher=_http_get_json,
    sleeper=time.sleep,
    clock=time.monotonic,
) -> tuple[str, str]:
    """Poll the commit's GitHub check run until Cloudflare Pages deploys it.

    Returns `(state, detail)` where `state` is `"ready"`, `"failed"`, or `"timeout"`.
    """
    if not GITHUB_REPO_RE.fullmatch(repo):
        raise ValueError(f"Invalid GitHub repository slug: {repo!r}")
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        raise ValueError(f"Invalid 40-character commit SHA: {commit_sha!r}")

    sha = commit_sha.lower()
    query = urllib.parse.urlencode(
        {"check_name": check_name, "filter": "latest", "per_page": "100"}
    )
    url = f"{GITHUB_API_BASE}/repos/{repo}/commits/{sha}/check-runs?{query}"
    deadline = clock() + max(timeout_secs, 0.0)
    base_poll = float(max(poll_secs, 1))

    while True:
        sleep_secs = base_poll
        try:
            data = fetcher(url, token=token)
        except urllib.error.HTTPError as exc:
            try:
                rate_remaining = exc.headers.get("X-RateLimit-Remaining") if exc.headers else None
                retry_after_raw = exc.headers.get("Retry-After") if exc.headers else None
                code = exc.code
            finally:
                exc.close()
            if code in (401, 404) or (
                code == 403 and rate_remaining != "0" and not retry_after_raw
            ):
                return ("failed", f"GitHub check-runs API returned HTTP {code}")
            if code in (403, 429):
                retry_after = _parse_retry_after(retry_after_raw)
                if retry_after is not None:
                    sleep_secs = max(base_poll, retry_after)
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
            pass
        else:
            runs = data.get("check_runs", []) if isinstance(data, dict) else []
            if isinstance(runs, list):
                matching = [
                    run
                    for run in runs
                    if isinstance(run, dict)
                    and run.get("name") == check_name
                    and isinstance(run.get("app"), dict)
                    and run["app"].get("slug") == app_slug
                ]
                if matching:
                    if not any(run.get("status") != "completed" for run in matching):
                        latest = max(matching, key=_safe_run_id)
                        conclusion = latest.get("conclusion")
                        run_id = latest.get("id")
                        if conclusion == "success":
                            return ("ready", f"check run {run_id} succeeded")
                        return (
                            "failed",
                            f"check run {run_id} concluded with {conclusion!r}",
                        )

        remaining = deadline - clock()
        if remaining <= 0:
            return (
                "timeout",
                f"no successful {check_name!r} check run for {sha[:12]}",
            )
        sleeper(min(sleep_secs, remaining))


def wait_for_live_site(
    expected_entries: list[tuple[str, str | None]],
    key: str,
    timeout_secs: float,
    poll_secs: int,
    fetcher=_http_get_text,
    sleeper=time.sleep,
    clock=time.monotonic,
) -> bool:
    """Poll live sitemap.xml and key file until live metadata matches the repo."""
    expected_map = dict(expected_entries)
    deadline = clock() + max(timeout_secs, 0.0)
    base_poll = float(max(poll_secs, 1))
    sitemap_url = f"{CANONICAL_PREFIX}sitemap.xml"
    key_url = f"{CANONICAL_PREFIX}{key}.txt"

    while True:
        try:
            live_entries = parse_sitemap_entries(fetcher(sitemap_url))
            if dict(live_entries) == expected_map:
                live_key = fetcher(key_url).strip()
                if live_key == key:
                    return True
        except urllib.error.HTTPError as exc:
            exc.close()
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            OSError,
            ValueError,
            ET.ParseError,
        ):
            pass

        remaining = deadline - clock()
        if remaining <= 0:
            return False
        sleeper(min(base_poll, remaining))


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
        return resp.status, _read_bounded(resp).decode("utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Submit irlume.org URLs to IndexNow.")
    parser.add_argument(
        "--site-dir",
        type=Path,
        default=ROOT / "site",
        help="Path to the site/ directory (default: repo site/).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=ROOT,
        help="Path to the git repository root for --changed-only diff lookup (default: repo root).",
    )
    parser.add_argument(
        "--github-repo",
        default="",
        help="Optional owner/repo slug to wait for the commit's Cloudflare Pages check run.",
    )
    parser.add_argument(
        "--commit-sha",
        default="",
        help="Optional 40-char commit SHA paired with --github-repo (or used with --changed-only).",
    )
    parser.add_argument(
        "--base-sha",
        default="",
        help="Optional 40-char base commit SHA for --changed-only push ranges (all-zero SHA ignored).",
    )
    parser.add_argument(
        "--since-last-success-workflow",
        default="",
        help="Optional GitHub Actions workflow filename (e.g. indexnow.yml) to diff from the last successful run on --workflow-branch, recovering superseded or failed pushes.",
    )
    parser.add_argument(
        "--workflow-branch",
        default="main",
        help="Branch name queried with --since-last-success-workflow (default: 'main').",
    )
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Submit only canonical URLs affected by changed files in git (falls back to all sitemap URLs if diff is unavailable).",
    )
    parser.add_argument(
        "--changed-files",
        nargs="*",
        default=None,
        help="Explicit repo-relative changed file paths (implies --changed-only without calling git).",
    )
    parser.add_argument(
        "--deploy-check-name",
        default=DEPLOY_CHECK_NAME,
        help=f"GitHub check run name to wait for (default: {DEPLOY_CHECK_NAME!r}).",
    )
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=180,
        help="Maximum seconds to wait for live Cloudflare Pages deploy and sitemap sync (default: 180).",
    )
    parser.add_argument(
        "--poll-seconds",
        type=int,
        default=15,
        help="Interval between deploy and live sitemap polls in seconds (default: 15).",
    )
    parser.add_argument(
        "--skip-wait",
        action="store_true",
        help="Skip waiting for deploy check run and live https://irlume.org/sitemap.xml sync.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the IndexNow JSON payload and exit without making network calls.",
    )
    args = parser.parse_args(argv)

    changed_mode = args.changed_only or args.changed_files is not None
    if args.github_repo and not args.commit_sha:
        parser.error("--github-repo and --commit-sha must be provided together")
    if args.commit_sha and not args.github_repo and not changed_mode:
        parser.error("--github-repo and --commit-sha must be provided together")
    if args.github_repo and not GITHUB_REPO_RE.fullmatch(args.github_repo):
        parser.error(f"invalid --github-repo value: {args.github_repo!r}")
    if args.commit_sha and not COMMIT_SHA_RE.fullmatch(args.commit_sha):
        parser.error(f"invalid --commit-sha value: {args.commit_sha!r}")

    clean_base = args.base_sha.strip()
    if clean_base == ZERO_COMMIT_SHA:
        clean_base = ""
    if clean_base:
        if not changed_mode:
            parser.error("--base-sha requires --changed-only")
        if not COMMIT_SHA_RE.fullmatch(clean_base):
            parser.error(f"invalid --base-sha value: {args.base_sha!r}")

    workflow_file = args.since_last_success_workflow.strip()
    if workflow_file:
        if not args.changed_only or not args.github_repo or not args.commit_sha:
            parser.error(
                "--since-last-success-workflow requires --changed-only, --github-repo, and --commit-sha"
            )
        if not WORKFLOW_FILE_RE.fullmatch(workflow_file):
            parser.error(f"invalid --since-last-success-workflow value: {workflow_file!r}")
        if not BRANCH_NAME_RE.fullmatch(args.workflow_branch):
            parser.error(f"invalid --workflow-branch value: {args.workflow_branch!r}")

    raw_token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    token = raw_token.strip() or None

    key = discover_indexnow_key(args.site_dir)
    entries = parse_sitemap_entries((args.site_dir / "sitemap.xml").read_text(encoding="utf-8"))
    all_urls = [url for url, _ in entries]

    if args.changed_files is not None:
        urls = select_urls_for_changed_files(args.changed_files, all_urls)
    elif args.changed_only:
        diff_sha = args.commit_sha
        if not diff_sha:
            head_proc = _run_git(args.repo_root, ["rev-parse", "--verify", "--quiet", "HEAD"])
            if head_proc is not None and head_proc.returncode == 0:
                candidate = head_proc.stdout.decode("utf-8", errors="replace").strip()
                if COMMIT_SHA_RE.fullmatch(candidate):
                    diff_sha = candidate

        diff_base: str | None = clean_base or None
        require_ancestor = False
        history_unverified = False
        if workflow_file and not args.dry_run:
            last_ok = find_last_successful_workflow_sha(
                repo=args.github_repo,
                workflow_file=workflow_file,
                branch=args.workflow_branch,
                exclude_sha=args.commit_sha,
                token=token,
            )
            if last_ok is None:
                history_unverified = True
            else:
                diff_base = last_ok
                require_ancestor = True

        if history_unverified:
            changed = None
        elif diff_sha:
            changed = git_changed_files(
                args.repo_root,
                diff_sha,
                diff_base,
                require_ancestor=require_ancestor,
            )
        else:
            changed = None

        if changed is None:
            print(
                f"WARN: could not verify changed files since last successful run; "
                f"falling back to all {len(all_urls)} sitemap URLs",
                file=sys.stderr,
            )
            urls = list(all_urls)
        else:
            urls = select_urls_for_changed_files(changed, all_urls)
    else:
        urls = list(all_urls)

    if not urls:
        if args.dry_run:
            print(json.dumps({"skipped": True, "reason": "no changed canonical URLs", "urlList": []}, indent=2))
        else:
            print("OK: 0 changed canonical URLs; skipping IndexNow")
        return 0

    payload = build_payload(key, urls)

    if args.dry_run:
        print(json.dumps(payload, indent=2))
        return 0

    if not args.skip_wait:
        wait_budget = float(max(args.wait_seconds, 0))
        deadline = time.monotonic() + wait_budget
        if args.github_repo:
            state, detail = wait_for_deploy_check(
                repo=args.github_repo,
                commit_sha=args.commit_sha,
                timeout_secs=max(0.0, deadline - time.monotonic()),
                poll_secs=args.poll_seconds,
                check_name=args.deploy_check_name,
                token=token,
            )
            if state != "ready":
                print(
                    f"ERROR: deployment check for {args.commit_sha[:12]} did not succeed "
                    f"({state}: {detail})",
                    file=sys.stderr,
                )
                return 1
            live_timeout = max(
                min(wait_budget, float(MIN_LIVE_PROPAGATION_SECS)),
                deadline - time.monotonic(),
            )
        else:
            live_timeout = wait_budget

        ready = wait_for_live_site(
            expected_entries=entries,
            key=key,
            timeout_secs=live_timeout,
            poll_secs=args.poll_seconds,
        )
        if not ready:
            print(
                f"ERROR: live {CANONICAL_PREFIX}sitemap.xml did not match all "
                f"{len(entries)} expected entries within {int(round(live_timeout))}s",
                file=sys.stderr,
            )
            return 1

    try:
        status, resp_body = submit_indexnow(payload)
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
            code = exc.code
        finally:
            exc.close()
        print(f"ERROR: IndexNow returned HTTP {code}: {err_body}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        print(f"ERROR: IndexNow request failed: {exc}", file=sys.stderr)
        return 1

    if status not in (200, 202):
        print(f"ERROR: unexpected IndexNow HTTP status {status}: {resp_body}", file=sys.stderr)
        return 1

    print(f"OK: IndexNow accepted {len(urls)} URLs (HTTP {status})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

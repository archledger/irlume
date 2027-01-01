#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Does the AUR's irlume-git match main's recipe? (ADR-0037 section 3)

An AUR helper builds irlume-git from the AUR's own copy of the recipe, which
only the maintainer's AUR key can update. This compares that copy with
packaging/arch-git/ and exits 1 when they differ, or when the AUR does not
serve the package, so a recipe change on main is not left unpublished
unseen. It runs daily (.github/workflows/aur-recipe.yml), where ci-alert.yml
turns a failure into a ci-alert issue.

  python3 scripts/check-aur-recipe.py
"""

from __future__ import annotations

import email.utils
import http.client
import math
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "irlume-git"
# .SRCINFO too: AUR helpers and the AUR's RPC read the split packages,
# dependencies, provides and conflicts from it, not from the PKGBUILD.
FILES = ("PKGBUILD", ".SRCINFO", "irlume.install")
# cgit's plain view of the AUR repository's default branch.
URL = "https://aur.archlinux.org/cgit/aur.git/plain/{name}?h={package}"
TIMEOUT_SECONDS = 30
# Bounded backoff for transient aur.archlinux.org cgit 5xx/network hiccups.
RETRY_DELAYS = (2.0, 5.0, 15.0)
MAX_RETRY_DELAY = 30.0
TRANSIENT_HTTP_CODES = frozenset({408, 429})


class FetchError(RuntimeError):
    """Raised when the AUR recipe file could not be fetched."""


def _is_transient_http(code: int) -> bool:
    return code in TRANSIENT_HTTP_CODES or 500 <= code < 600


def _parse_retry_after(header: str | None, *, now: datetime | None = None) -> float | None:
    if not header:
        return None
    value = header.strip()
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        pass
    else:
        if math.isfinite(seconds) and seconds >= 0.0:
            return seconds
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError, IndexError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    current = now if now is not None else datetime.now(timezone.utc)
    delta = (parsed - current).total_seconds()
    return delta if delta > 0.0 else 0.0


def _retry_delay(
    base_delay: float,
    error: BaseException,
    *,
    now: datetime | None = None,
) -> float:
    delay = min(max(base_delay, 0.0), MAX_RETRY_DELAY)
    if isinstance(error, urllib.error.HTTPError) and error.headers is not None:
        retry_after = _parse_retry_after(error.headers.get("Retry-After"), now=now)
        if retry_after is not None:
            delay = min(max(delay, retry_after), MAX_RETRY_DELAY)
    return delay


def fetch(
    url: str,
    *,
    opener: Callable[..., Any] = urllib.request.urlopen,
    sleep: Callable[[float], None] = time.sleep,
    delays: Sequence[float] = RETRY_DELAYS,
) -> str | None:
    """The file at `url`, or None when the AUR does not serve it."""
    max_attempts = len(delays) + 1
    for attempt in range(1, max_attempts + 1):
        # Construct a fresh Request per attempt: urllib's proxy and redirect
        # handlers mutate Request state in place across calls.
        request = urllib.request.Request(url, headers={"User-Agent": "irlume-aur-recipe-check"})
        transient_error: BaseException
        wait: float
        try:
            with opener(request, timeout=TIMEOUT_SECONDS) as response:
                return response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            try:
                if error.code == 404:
                    return None
                if not _is_transient_http(error.code):
                    raise FetchError(f"failed to fetch {url}: {error}") from error
                if attempt >= max_attempts:
                    label = "attempt" if attempt == 1 else "attempts"
                    raise FetchError(f"failed to fetch {url} after {attempt} {label}: {error}") from error
                wait = _retry_delay(delays[attempt - 1], error)
                transient_error = error
            finally:
                error.close()
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as error:
            if isinstance(error, ssl.SSLCertVerificationError) or (
                isinstance(error, urllib.error.URLError)
                and isinstance(error.reason, ssl.SSLCertVerificationError)
            ):
                raise FetchError(f"failed to fetch {url}: {error}") from error
            if attempt >= max_attempts:
                label = "attempt" if attempt == 1 else "attempts"
                raise FetchError(f"failed to fetch {url} after {attempt} {label}: {error}") from error
            wait = _retry_delay(delays[attempt - 1], error)
            transient_error = error
        except UnicodeDecodeError as error:
            raise FetchError(f"failed to decode {url} as UTF-8: {error}") from error
        print(
            f"check-aur-recipe: transient error fetching {url} "
            f"(attempt {attempt}/{max_attempts}): {transient_error}; retrying in {wait:g}s",
            file=sys.stderr,
        )
        sleep(wait)
    raise AssertionError("unreachable")


def drift(local: Callable[[str], str], remote: Callable[[str], str | None]) -> list[str]:
    """Each way the AUR's copy differs from main's, as a sentence."""
    problems = []
    for name in FILES:
        published = remote(name)
        if published is None:
            problems.append(f"the AUR does not serve {PACKAGE}'s {name}: publish packaging/arch-git/")
        elif published != local(name):
            problems.append(
                f"the AUR's {PACKAGE} {name} differs from main's packaging/arch-git/{name}: "
                "push it with the maintainer's AUR key (ADR-0037 section 3)"
            )
    return problems


def main() -> int:
    try:
        problems = drift(
            lambda name: (ROOT / "packaging" / "arch-git" / name).read_text(),
            lambda name: fetch(URL.format(name=name, package=PACKAGE)),
        )
    except FetchError as error:
        print(f"check-aur-recipe: {error}", file=sys.stderr)
        return 1
    for problem in problems:
        print(f"check-aur-recipe: {problem}", file=sys.stderr)
    if not problems:
        print(f"check-aur-recipe: the AUR's {PACKAGE} matches main's recipe")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

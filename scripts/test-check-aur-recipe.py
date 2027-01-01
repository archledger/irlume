#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""The AUR drift check reports a difference and passes a match (ADR-0037)."""

from __future__ import annotations

import contextlib
import email.message
import http.client
import importlib.util
import io
import ssl
import sys
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("check_aur_recipe", ROOT / "scripts" / "check-aur-recipe.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

LOCAL = {
    "PKGBUILD": "pkgbase=irlume-git\n",
    ".SRCINFO": "pkgbase = irlume-git\n",
    "irlume.install": "post_install() { :; }\n",
}


class _FakeResponse:
    def __init__(self, body: bytes | None = None, read_error: Exception | None = None) -> None:
        self._body = body
        self._read_error = read_error
        self.closed = False

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.closed = True

    def read(self) -> bytes:
        if self._read_error is not None:
            raise self._read_error
        assert self._body is not None
        return self._body


def _http_error(
    code: int,
    reason: str = "error",
    headers: dict[str, str] | None = None,
    url: str = "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=irlume-git",
) -> urllib.error.HTTPError:
    message = email.message.Message()
    for key, value in (headers or {}).items():
        message[key] = value
    return urllib.error.HTTPError(url, code, reason, message, io.BytesIO(b""))


class AurDrift(unittest.TestCase):
    def test_a_match_passes(self) -> None:
        self.assertEqual(CHECK.drift(LOCAL.get, LOCAL.get), [])

    def test_a_difference_is_reported(self) -> None:
        remote = dict(LOCAL, PKGBUILD="pkgbase=irlume-git\npkgrel=2\n")
        problems = CHECK.drift(LOCAL.get, remote.get)
        self.assertEqual(len(problems), 1)
        self.assertIn("PKGBUILD differs", problems[0])

    def test_a_stale_srcinfo_beside_a_current_pkgbuild_is_reported(self) -> None:
        remote = dict(LOCAL, **{".SRCINFO": "pkgbase = irlume-git\npkgname = irlume-git\n"})
        problems = CHECK.drift(LOCAL.get, remote.get)
        self.assertEqual(len(problems), 1)
        self.assertIn(".SRCINFO differs", problems[0])

    def test_an_unpublished_package_is_reported(self) -> None:
        problems = CHECK.drift(LOCAL.get, lambda name: None)
        self.assertEqual(len(problems), 3)
        self.assertTrue(all("does not serve" in p for p in problems))

    def test_the_files_compared_are_the_generated_ones(self) -> None:
        for name in CHECK.FILES:
            self.assertTrue((ROOT / "packaging" / "arch-git" / name).is_file(), name)


class AurFetchRetry(unittest.TestCase):
    def test_retries_transient_http_5xx_with_fresh_request_per_attempt(self) -> None:
        err_502 = _http_error(502, "Bad Gateway")
        err_503 = _http_error(503, "Service Unavailable")
        outcomes: list[object] = [err_502, err_503, _FakeResponse(b"pkgbase=irlume-git\n")]
        requests_seen: list[object] = []
        sleeps: list[float] = []
        stderr = io.StringIO()

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            requests_seen.append(request)
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome  # type: ignore[return-value]

        with contextlib.redirect_stderr(stderr):
            body = CHECK.fetch(
                "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=irlume-git",
                opener=opener,
                sleep=sleeps.append,
                delays=(2.0, 5.0, 15.0),
            )

        self.assertEqual(body, "pkgbase=irlume-git\n")
        self.assertEqual(sleeps, [2.0, 5.0])
        self.assertEqual(len({id(req) for req in requests_seen}), 3)
        self.assertTrue(err_502.fp.closed)
        self.assertTrue(err_503.fp.closed)
        self.assertIn("502", stderr.getvalue())
        self.assertIn("503", stderr.getvalue())

    def test_retries_429_with_bounded_retry_after_header(self) -> None:
        outcomes: list[object] = [
            _http_error(429, "Too Many Requests", {"Retry-After": "12"}),
            _http_error(503, "Service Unavailable", {"Retry-After": "3600"}),
            _http_error(503, "Service Unavailable", {"Retry-After": "Fri, 01 Jan 2099 00:00:00 GMT"}),
            _FakeResponse(b"ok\n"),
        ]
        sleeps: list[float] = []

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome  # type: ignore[return-value]

        with contextlib.redirect_stderr(io.StringIO()):
            body = CHECK.fetch(
                "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=irlume-git",
                opener=opener,
                sleep=sleeps.append,
                delays=(2.0, 5.0, 15.0),
            )

        self.assertEqual(body, "ok\n")
        self.assertEqual(sleeps, [12.0, CHECK.MAX_RETRY_DELAY, CHECK.MAX_RETRY_DELAY])

    def test_retries_urlerror_timeout_and_incomplete_read(self) -> None:
        incomplete = _FakeResponse(read_error=http.client.IncompleteRead(b"partial"))
        final = _FakeResponse(b"complete\n")
        outcomes: list[object] = [
            urllib.error.URLError("temporary failure in name resolution"),
            TimeoutError("timed out"),
            incomplete,
            final,
        ]
        sleeps: list[float] = []

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome  # type: ignore[return-value]

        with contextlib.redirect_stderr(io.StringIO()):
            body = CHECK.fetch(
                "https://aur.archlinux.org/cgit/aur.git/plain/.SRCINFO?h=irlume-git",
                opener=opener,
                sleep=sleeps.append,
                delays=(1.0, 2.0, 4.0),
            )

        self.assertEqual(body, "complete\n")
        self.assertEqual(sleeps, [1.0, 2.0, 4.0])
        self.assertTrue(incomplete.closed)
        self.assertTrue(final.closed)

    def test_exhausted_transport_retries_raise_fetch_error(self) -> None:
        calls = 0
        sleeps: list[float] = []
        errors: list[Exception] = [
            urllib.error.URLError("network unreachable"),
            TimeoutError("read timed out"),
            urllib.error.URLError("connection reset"),
        ]

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            nonlocal calls
            calls += 1
            raise errors[calls - 1]

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(CHECK.FetchError) as ctx:
            CHECK.fetch(
                "https://aur.archlinux.org/cgit/aur.git/plain/.SRCINFO?h=irlume-git",
                opener=opener,
                sleep=sleeps.append,
                delays=(1.0, 2.0),
            )

        self.assertEqual(calls, 3)
        self.assertEqual(sleeps, [1.0, 2.0])
        self.assertIn("3 attempts", str(ctx.exception))
        self.assertIn("connection reset", str(ctx.exception))

    def test_http_404_returns_none_without_retrying(self) -> None:
        calls = 0
        sleeps: list[float] = []
        err_404 = _http_error(404, "Not Found")

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            nonlocal calls
            calls += 1
            raise err_404

        body = CHECK.fetch(
            "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=irlume-git",
            opener=opener,
            sleep=sleeps.append,
            delays=(2.0, 5.0),
        )

        self.assertIsNone(body)
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])
        self.assertTrue(err_404.fp.closed)

    def test_non_transient_http_4xx_fails_immediately(self) -> None:
        calls = 0
        sleeps: list[float] = []
        err_403 = _http_error(403, "Forbidden")

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            nonlocal calls
            calls += 1
            raise err_403

        with self.assertRaises(CHECK.FetchError) as ctx:
            CHECK.fetch(
                "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=irlume-git",
                opener=opener,
                sleep=sleeps.append,
                delays=(2.0, 5.0),
            )

        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])
        self.assertTrue(err_403.fp.closed)
        self.assertIn("403", str(ctx.exception))

    def test_exhausted_transient_retries_raise_fetch_error(self) -> None:
        calls = 0
        sleeps: list[float] = []

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            nonlocal calls
            calls += 1
            raise _http_error(502, "Bad Gateway")

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(CHECK.FetchError) as ctx:
            CHECK.fetch(
                "https://aur.archlinux.org/cgit/aur.git/plain/irlume.install?h=irlume-git",
                opener=opener,
                sleep=sleeps.append,
                delays=(2.0, 5.0, 15.0),
            )

        self.assertEqual(calls, 4)
        self.assertEqual(sleeps, [2.0, 5.0, 15.0])
        self.assertIn("4 attempts", str(ctx.exception))
        self.assertIn("502", str(ctx.exception))

    def test_main_reports_fetch_error_cleanly_and_exits_1(self) -> None:
        stderr = io.StringIO()
        with (
            mock.patch.object(
                CHECK,
                "fetch",
                side_effect=CHECK.FetchError("failed to fetch PKGBUILD after 4 attempts: HTTP Error 502: Bad Gateway"),
            ),
            contextlib.redirect_stderr(stderr),
        ):
            rc = CHECK.main()

        self.assertEqual(rc, 1)
        self.assertIn("check-aur-recipe: failed to fetch PKGBUILD after 4 attempts", stderr.getvalue())

    def test_retries_http_408_and_ignores_invalid_retry_after(self) -> None:
        outcomes: list[object] = [
            _http_error(408, "Request Timeout", {"Retry-After": "1 Jan , 12:00"}),
            _http_error(502, "Bad Gateway", {"Retry-After": "-5"}),
            _http_error(503, "Service Unavailable", {"Retry-After": "nan"}),
            _FakeResponse(b"ok\n"),
        ]
        sleeps: list[float] = []

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome  # type: ignore[return-value]

        with contextlib.redirect_stderr(io.StringIO()):
            body = CHECK.fetch(
                "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=irlume-git",
                opener=opener,
                sleep=sleeps.append,
                delays=(2.0, 5.0, 15.0),
            )

        self.assertEqual(body, "ok\n")
        self.assertEqual(sleeps, [2.0, 5.0, 15.0])

    def test_retry_after_http_date_exceeding_schedule_is_clamped(self) -> None:
        fixed_now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        near = format_datetime(fixed_now + timedelta(seconds=18), usegmt=True)
        far = format_datetime(fixed_now + timedelta(seconds=300), usegmt=True)
        past = format_datetime(fixed_now - timedelta(seconds=60), usegmt=True)
        naive_utc = "Fri, 01 Jan 2027 12:00:14 -0000"

        with contextlib.closing(_http_error(503, headers={"Retry-After": near})) as err_near:
            self.assertAlmostEqual(CHECK._retry_delay(2.0, err_near, now=fixed_now), 18.0)
        with contextlib.closing(_http_error(503, headers={"Retry-After": far})) as err_far:
            self.assertEqual(CHECK._retry_delay(2.0, err_far, now=fixed_now), CHECK.MAX_RETRY_DELAY)
        with contextlib.closing(_http_error(503, headers={"Retry-After": past})) as err_past:
            self.assertEqual(CHECK._retry_delay(2.0, err_past, now=fixed_now), 2.0)
        with contextlib.closing(_http_error(503, headers={"Retry-After": naive_utc})) as err_naive:
            self.assertAlmostEqual(CHECK._retry_delay(2.0, err_naive, now=fixed_now), 14.0)

    def test_tls_certificate_verification_error_fails_immediately(self) -> None:
        for raised in (
            urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed")),
            ssl.SSLCertVerificationError(1, "direct certificate verify failed"),
        ):
            with self.subTest(raised=type(raised).__name__):
                calls = 0
                sleeps: list[float] = []

                def opener(request: object, timeout: float = 30) -> _FakeResponse:
                    nonlocal calls
                    calls += 1
                    raise raised

                with self.assertRaises(CHECK.FetchError) as ctx:
                    CHECK.fetch(
                        "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=irlume-git",
                        opener=opener,
                        sleep=sleeps.append,
                        delays=(2.0, 5.0),
                    )

                self.assertEqual(calls, 1)
                self.assertEqual(sleeps, [])
                self.assertIn("certificate verify failed", str(ctx.exception))

    def test_invalid_utf8_body_raises_fetch_error_without_retrying(self) -> None:
        calls = 0
        sleeps: list[float] = []
        bad_response = _FakeResponse(b"\xff\xfe")

        def opener(request: object, timeout: float = 30) -> _FakeResponse:
            nonlocal calls
            calls += 1
            return bad_response

        with self.assertRaises(CHECK.FetchError) as ctx:
            CHECK.fetch(
                "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h=irlume-git",
                opener=opener,
                sleep=sleeps.append,
                delays=(2.0, 5.0),
            )

        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])
        self.assertTrue(bad_response.closed)
        self.assertIn("UTF-8", str(ctx.exception))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)

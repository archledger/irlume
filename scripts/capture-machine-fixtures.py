#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Capture the machine-API fixtures in schemas/fixtures/ from a real engine.

The fixtures exist so a consumer can develop against documents irlume actually
wrote rather than documents someone imagined. That only holds if they are
re-captured from a real run when the surface changes, which is what this script
is for; run it before cutting a release, and commit what changes.

Every document here comes from a read-only command. Nothing enrolls, wires PAM,
or writes to the system.

Two fields are not verbatim, and both are deliberate:

  * profile and scan display names are replaced with neutral placeholders,
    because they are user text and the maintainer capturing a fixture should not
    have to publish their own;
  * `engine_version` is left exactly as the engine wrote it, so a stale fixture
    set is visible rather than hidden.

Usage:
  scripts/capture-machine-fixtures.py [--irlume PATH] [--out DIR]
                                      [--version-suffix VER]
                                      [--non-root-user USER]
                                      [--skip-support-report]

Pass --version-suffix X.Y.Z in a disposable candidate environment so historical
fixtures (such as *-0.21.0.json) are preserved alongside the new candidate set.
Pass --non-root-user USER when running as root to capture a representative
non-root doctor fixture (covering reason="requires_admin") and a user-scoped
support-report fixture (effective_privilege="user"). JSON mode rejects --probe,
so support-report is always captured read-only without --probe.
"""

import argparse
import json
import os
import pwd
import re
import subprocess
import sys

UNREACHABLE_SOCKET = "/nonexistent/irlume-fixture-capture.sock"
FORBIDDEN_SUPPORT_SUBSTRINGS = (
    "/dev/video",
    "/dev/v4l/",
    "/etc/pam.d",
    "/usr/lib/pam.d",
    "/home/",
    "/root/",
)
NON_ROOT_SCRUB_ENV = (
    "SUDO_UID",
    "SUDO_USER",
    "SUDO_GID",
    "SUDO_COMMAND",
    "DOAS_USER",
    "PKEXEC_UID",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CURRENT_DESKTOP",
    "DESKTOP_SESSION",
    "XDG_SESSION_TYPE",
    "WAYLAND_DISPLAY",
    "DISPLAY",
)
VERSION_SUFFIX_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]*$")
USERNAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9._-]*\$?$")

# What each fixture is supposed to be: "ok", or the error code it must carry.
# Kept beside the capture list rather than derived from it, so a command that
# starts failing is caught instead of quietly redefining the fixture.
# Field values a fixture must carry to be the fixture it claims to be. Without
# this, status-daemon-unreachable.json and status-daemon-running.json are both
# just "an ok status document" and a capture run with the daemon up would
# silently record two identical fixtures.
REQUIRED_FIELDS = {
    "status-daemon-running.json": [(("data", "daemon"), "running")],
    "status-daemon-unreachable.json": [(("data", "daemon"), "unreachable")],
    "doctor-nonroot.json": [(("command",), "doctor")],
    "config-list.json": [(("command",), "config.list"), (("data", "section"), "all")],
    "config-get.json": [(("command",), "config.get"), (("data", "setting", "key"), "rgb_blc")],
    "support-report.json": [(("command",), "support-report"), (("data", "report_schema"), 1)],
}

EXPECTED = {
    "version.json": "ok",
    "status-daemon-running.json": "ok",
    # status reports daemon state as data rather than failing, so this is an
    # ok document. What distinguishes it from status-daemon-running.json is
    # data.daemon, asserted below.
    "status-daemon-unreachable.json": "ok",
    "doctor.json": "ok",
    "doctor-nonroot.json": "ok",
    "login-status.json": "ok",
    "profiles-list.json": "ok",
    "models-list.json": "ok",
    "config-list.json": "ok",
    "config-get.json": "ok",
    "support-report.json": "ok",
    "error-daemon-unavailable.json": "daemon-unavailable",
    "error-unsupported-contract.json": "unsupported-contract",
    "error-usage-error.json": "usage-error",
}


def run(binary, argv, env_extra=None, as_user=None):
    env = dict(os.environ)
    if as_user is not None:
        for key in NON_ROOT_SCRUB_ENV:
            env.pop(key, None)
    if env_extra:
        env.update(env_extra)
    cmd = [binary] + argv
    if as_user is not None:
        cmd = ["runuser", "-u", as_user, "--"] + cmd
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=180)
    if proc.stderr:
        print(f"warning: {' '.join(argv)} wrote to stderr: {proc.stderr.strip()}", file=sys.stderr)
    # The exit status is returned, not dropped. A fixture is a claim about what
    # this engine writes, and a capture that silently recorded a failed command
    # would make the conformance suite validate against a document the engine
    # only produces when something is wrong.
    return proc


def suffixed_name(base_name, version_suffix):
    if not version_suffix:
        return base_name
    stem, ext = os.path.splitext(base_name)
    return f"{stem}-{version_suffix}{ext}"


def sanitize_support_report(raw, *, expect_non_root=False):
    """Verify a captured support-report --json fixture is one-line, probe-free,
    free of forbidden host/device paths, and unprivileged when expected."""
    if raw.count("\n") != 1 or not raw.endswith("\n"):
        raise ValueError("support-report fixture must be one line ending with a newline")
    document = json.loads(raw)
    data = document.get("data", {})
    if not isinstance(data, dict):
        raise ValueError("support-report payload must be an object")
    if "support_probe" in data or "probe" in data:
        raise ValueError("support-report --json fixture must not include --probe data")
    if expect_non_root:
        if data.get("effective_privilege") != "user":
            raise ValueError(
                f"non-root support-report must record effective_privilege='user', "
                f"got {data.get('effective_privilege')!r}"
            )
        env_obj = data.get("environment")
        if isinstance(env_obj, dict):
            if "elevated_caller" in env_obj and env_obj["elevated_caller"] is not False:
                raise ValueError(
                    f"non-root support-report must record environment.elevated_caller=false, "
                    f"got {env_obj['elevated_caller']!r}"
                )
            caller_session = env_obj.get("caller_session")
            if (
                isinstance(caller_session, dict)
                and "elevated_caller" in caller_session
                and caller_session["elevated_caller"] is not False
            ):
                raise ValueError(
                    f"non-root support-report must record environment.caller_session.elevated_caller=false, "
                    f"got {caller_session['elevated_caller']!r}"
                )
    for forbidden in FORBIDDEN_SUPPORT_SUBSTRINGS:
        if forbidden in raw:
            raise ValueError(f"support-report fixture contains forbidden substring {forbidden!r}")
    return raw


def redact_sealed_account(raw):
    """Redact the account name the sealed-storage detail names, keeping every
    other byte as written: the detail reads "nothing is sealed for {account}",
    and the account is the capturing machine's, not engine text. The
    conformance suite rejects a fixture whose detail names any account other
    than the placeholder."""
    return re.sub(r"(nothing is sealed for )\S+?:", r"\1user:", raw)


def redact_profiles(raw):
    """Replace user-chosen display names with placeholders, keeping the counts,
    the ordering and every other field as captured."""
    document = json.loads(raw)
    profiles = document.get("data", {}).get("profiles", [])
    for profile_index, profile in enumerate(profiles, start=1):
        profile["display_name"] = f"Face Profile {profile_index}"
        for scan_index, scan in enumerate(profile.get("scans", []), start=1):
            scan["display_name"] = f"Face Scan {scan_index}"
    # separators match serde_json's compact form, so a fixture stays
    # byte-comparable with engine output apart from the redacted names.
    return json.dumps(document, separators=(",", ":"), sort_keys=False) + "\n"


def redact_existing(paths):
    """Apply the fixture redactions to already-committed fixture files.

    A versioned fixture's original machine cannot be re-captured (its
    installed engine and disposable guest are gone), so a redaction fix
    reaches those files through this path instead of a hand edit: the
    same function a capture runs, applied to the committed bytes. Every
    file must stay what the engine writes: one line, valid JSON.
    """
    failures = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as handle:
                raw = handle.read()
        except OSError as error:
            failures.append(f"{path}: {error}")
            continue
        redacted = redact_sealed_account(raw)
        if redacted == raw:
            print(f"{path}: nothing to redact")
            continue
        try:
            document = json.loads(redacted)
        except json.JSONDecodeError as error:
            failures.append(f"{path}: redaction broke the JSON ({error}); NOT written")
            continue
        if redacted.count("\n") != 1 or not redacted.endswith("\n"):
            failures.append(f"{path}: redaction broke the one-line shape; NOT written")
            continue
        if document.get("ok") is not True:
            failures.append(f"{path}: not an ok document; NOT written")
            continue
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(redacted)
        print(f"{path}: sealed-storage account redacted")
    if failures:
        print("\nnot redacted:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    return 0


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--irlume", default="irlume", help="the binary to capture from")
    parser.add_argument("--out", default=os.path.join(root, "schemas", "fixtures", "v1"))
    parser.add_argument(
        "--version-suffix",
        metavar="VER",
        help="append -VER before .json so historical fixtures (such as *-0.21.0.json) are preserved",
    )
    parser.add_argument(
        "--non-root-user",
        metavar="USER",
        help="when capturing as root, also capture doctor-nonroot and user-scoped support-report as USER via runuser",
    )
    parser.add_argument(
        "--skip-support-report",
        action="store_true",
        help="skip capturing support-report --json",
    )
    parser.add_argument(
        "--redact-existing",
        metavar="PATH",
        nargs="+",
        help="apply the capture redactions (the sealed-storage account name) to "
        "already-committed fixture files and exit; for versioned fixtures whose "
        "original machine cannot be re-captured",
    )
    args = parser.parse_args()
    if args.redact_existing:
        return redact_existing(args.redact_existing)
    if args.version_suffix is not None:
        if ".." in args.version_suffix or not VERSION_SUFFIX_RE.fullmatch(args.version_suffix):
            print(
                f"invalid --version-suffix {args.version_suffix!r}: expected version label like 0.22.0",
                file=sys.stderr,
            )
            return 2
    running_as_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if args.non_root_user is not None:
        if args.non_root_user == "root" or not USERNAME_RE.fullmatch(args.non_root_user):
            print(
                f"invalid --non-root-user {args.non_root_user!r}: expected an ordinary non-root account name",
                file=sys.stderr,
            )
            return 2
        try:
            pw_entry = pwd.getpwnam(args.non_root_user)
        except KeyError:
            print(
                f"unknown --non-root-user {args.non_root_user!r}: account not found",
                file=sys.stderr,
            )
            return 2
        if pw_entry.pw_uid == 0:
            print(
                f"invalid --non-root-user {args.non_root_user!r}: account resolves to UID 0 (root)",
                file=sys.stderr,
            )
            return 2
        if not running_as_root:
            print(
                "--non-root-user is only needed when capturing as root; "
                "ordinary runs already capture non-root doctor and user-scoped support-report",
                file=sys.stderr,
            )
            return 2
    elif running_as_root:
        print(
            "note: capturing as root omits non-root doctor requires_admin checks and "
            "records effective_privilege=root in support-report; pass --non-root-user USER "
            "in a disposable guest to capture representative non-root outputs.",
            file=sys.stderr,
        )
    os.makedirs(args.out, exist_ok=True)

    unreachable = {"IRLUME_SOCKET": UNREACHABLE_SOCKET}
    captures = [
        ("version.json", ["version", "--json"], None, None, None),
        ("status-daemon-running.json", ["status", "--json"], None, None, None),
        ("status-daemon-unreachable.json", ["status", "--json"], unreachable, None, None),
        ("doctor.json", ["doctor", "--json"], None, redact_sealed_account, None),
        ("login-status.json", ["login", "status", "--json"], None, None, None),
        ("profiles-list.json", ["profiles", "list", "--json"], None, redact_profiles, None),
        ("models-list.json", ["models", "list", "--json"], None, None, None),
        ("config-list.json", ["config", "list", "--json"], None, None, None),
        ("config-get.json", ["config", "get", "rgb_blc", "--json"], None, None, None),
        (
            "error-daemon-unavailable.json",
            ["profiles", "list", "--json"],
            unreachable,
            None,
            None,
        ),
        ("error-unsupported-contract.json", ["status", "--contract", "999", "--json"], None, None, None),
        ("error-usage-error.json", ["version", "--json", "--no-such-flag"], None, None, None),
    ]
    if args.non_root_user is not None:
        captures.insert(
            4,
            ("doctor-nonroot.json", ["doctor", "--json"], None, redact_sealed_account, args.non_root_user),
        )
    if not args.skip_support_report:
        expect_non_root = args.non_root_user is not None or not running_as_root
        # Read-only, camera-free JSON report (--probe is intentionally excluded because
        # JSON mode rejects --probe and probe-only evidence stays synthetic).
        captures.append(
            (
                "support-report.json",
                ["support-report", "--json"],
                None,
                lambda raw, non_root=expect_non_root: sanitize_support_report(
                    raw, expect_non_root=non_root
                ),
                args.non_root_user,
            )
        )

    failures = []
    for base_name, argv, env_extra, transform, as_user in captures:
        out_name = suffixed_name(base_name, args.version_suffix)
        try:
            proc = run(args.irlume, argv, env_extra, as_user=as_user)
        except FileNotFoundError as error:
            print(f"cannot run: {error}", file=sys.stderr)
            return 2
        raw = proc.stdout
        expected = EXPECTED[base_name]
        try:
            document = json.loads(raw)
        except json.JSONDecodeError as error:
            failures.append(f"{out_name}: output is not JSON ({error}); fixture NOT written")
            continue
        # What the fixture is supposed to be, asserted before it is written.
        # Valid JSON is not enough: an error document is valid JSON, and
        # overwriting an ok fixture with one would leave the conformance suite
        # validating the wrong shape while still reporting success.
        actual = "ok" if document.get("ok") else document.get("error", {}).get("code")
        if actual != expected:
            failures.append(
                f"{out_name}: expected {expected!r}, got {actual!r}; fixture NOT written"
            )
            continue
        # An ok document must come from a command that succeeded, and an error
        # document from one that did not.
        if (expected == "ok") != (proc.returncode == 0):
            failures.append(
                f"{out_name}: {expected!r} document with exit {proc.returncode}; fixture NOT written"
            )
            continue
        mismatched = None
        for path_parts, want in REQUIRED_FIELDS.get(base_name, []):
            node = document
            for part in path_parts:
                node = node.get(part) if isinstance(node, dict) else None
            if node != want:
                mismatched = f"{'.'.join(path_parts)} is {node!r}, expected {want!r}"
                break
        if mismatched:
            failures.append(f"{out_name}: {mismatched}; fixture NOT written")
            continue
        if transform is not None:
            try:
                raw = transform(raw)
            except ValueError as error:
                failures.append(f"{out_name}: {error}; fixture NOT written")
                continue
        path = os.path.join(args.out, out_name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(raw)
        who = f" as {as_user}" if as_user else ""
        print(f"{out_name}: {document.get('command')} ({actual}{who})")

    if failures:
        print("\nnot captured:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1

    print(
        "\nCaptured. Read the diff before committing: a fixture is a claim about "
        "what this engine writes."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

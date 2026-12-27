#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Regression tests for scripts/check-action-pins.sh (actions + container images)."""

from pathlib import Path
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKER = REPO_ROOT / "scripts/check-action-pins.sh"

PINNED_ACTION = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
PINNED_IMAGE = (
    "docker.io/library/ubuntu:22.04"
    "@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f"
)
PINNED_IMAGE_2 = (
    "docker.io/library/fedora:44"
    "@sha256:15da97ed9aa94dd3d92c3925eb89520f6c80e07ea7ee24cba848d1f8b6912b3e"
)


def run_checker(workflow_dir: Path | None = None) -> subprocess.CompletedProcess[str]:
    cmd = ["bash", str(CHECKER)]
    if workflow_dir is not None:
        cmd.append(str(workflow_dir))
    return subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


class CheckActionPinsTests(unittest.TestCase):
    def test_repo_workflows_pass(self):
        result = run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("workflow container image references are digest-pinned", result.stdout)
        self.assertIn("action references are SHA-pinned", result.stdout)

    def test_valid_pinned_workflow_passes(self):
        with tempfile.TemporaryDirectory(prefix="pin-valid-") as tmp:
            wf = Path(tmp) / "valid.yml"
            wf.write_text(
                f"""name: valid
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    container: ${{{{ matrix.container }}}}
    strategy:
      matrix:
        include:
          - label: fedora:44
            container: {PINNED_IMAGE_2}
    services:
      helper:
        image: {PINNED_IMAGE}
    steps:
      - uses: {PINNED_ACTION}
      - name: env docker run
        env:
          IMG: {PINNED_IMAGE}
        run: |
          cat <<'EOF' > /tmp/note.txt
          don't break shlex on an unquoted apostrophe inside a heredoc
          EOF
          if true; then docker run --rm --memory=1g -v "$PWD:/src:ro" "$IMG" bash -c 'true'; fi
          for i in 1; do podman pull {PINNED_IMAGE_2}; done
          exec docker create --name pinned-box {PINNED_IMAGE}
          podman run --rm --security-opt 'unmask=/proc/*' {PINNED_IMAGE_2} true
""",
                encoding="utf-8",
            )
            result = run_checker(Path(tmp))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_unpinned_action_and_container_variants(self):
        cases = [
            (
                "unpinned-action",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    container: {PINNED_IMAGE}
    steps:
      - uses: actions/checkout@v4
""",
                "NOT SHA-PINNED",
            ),
            (
                "unpinned-container-string",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    container: fedora:44
    steps:
      - uses: {PINNED_ACTION}
""",
                "NOT DIGEST-PINNED",
            ),
            (
                "unpinned-container-object",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    container:
      image: ubuntu:24.04
    steps:
      - uses: {PINNED_ACTION}
""",
                "NOT DIGEST-PINNED",
            ),
            (
                "unpinned-matrix-list",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    container:
      image: ${{{{ matrix.image }}}}
    strategy:
      matrix:
        image: ["{PINNED_IMAGE}", "debian:13"]
    steps:
      - uses: {PINNED_ACTION}
""",
                "debian:13",
            ),
            (
                "unpinned-matrix-include",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    container: ${{{{ matrix.container }}}}
    strategy:
      matrix:
        include:
          - label: arch
            container: archlinux:base-devel
    steps:
      - uses: {PINNED_ACTION}
""",
                "archlinux:base-devel",
            ),
            (
                "unpinned-service-image",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    services:
      db:
        image: postgres:16
    steps:
      - uses: {PINNED_ACTION}
""",
                "postgres:16",
            ),
            (
                "unpinned-docker-run",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: apparmor
        run: docker run --rm -v "$PWD:/p:ro" ubuntu:22.04 bash -c 'true'
""",
                "ubuntu:22.04",
            ),
            (
                "unpinned-docker-run-after-multiline-prelude",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: apparmor
        run: |
          set -euo pipefail
          docker run --rm -v "$PWD:/p:ro" ubuntu:22.04 bash -c 'true'
""",
                "ubuntu:22.04",
            ),
            (
                "unpinned-podman-run",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: arch
        run: podman run --rm --security-opt 'unmask=/proc/*' archlinux:latest true
""",
                "archlinux:latest",
            ),
            (
                "unpinned-env-docker-run",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: env docker
        env:
          IMG: ubuntu:26.04
        run: docker run --rm "$IMG" true
""",
                "ubuntu:26.04",
            ),
            (
                "unpinned-docker-after-shell-keyword",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: conditional run
        run: |
          if true; then docker run --rm ubuntu:22.04 true; fi
""",
                "ubuntu:22.04",
            ),
            (
                "unpinned-podman-pull-in-loop",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: loop pull
        run: |
          for i in 1; do podman pull --platform linux/amd64 alpine:3.21; done
""",
                "alpine:3.21",
            ),
            (
                "unpinned-docker-create-after-exec",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: create
        run: |
          cat <<'MSG'
          can't parse without heredoc stripping
          MSG
          exec docker create --name tmp debian:12
""",
                "debian:12",
            ),
            (
                "unpinned-docker-after-herestring",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: herestring before docker
        run: |
          grep -q ok <<< 'ok'
          grep -q ok <<< "$GITHUB_REF"
          docker run --rm ubuntu:22.04 true
""",
                "ubuntu:22.04",
            ),
            (
                "unpinned-docker-after-quoted-shift-operator",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: {PINNED_ACTION}
      - name: quoted shift before docker
        run: |
          echo "a << b"
          docker run --rm ubuntu:24.04 true
""",
                "ubuntu:24.04",
            ),
            (
                "truncated-sha256-digest",
                f"""name: bad
on: push
jobs:
  a:
    runs-on: ubuntu-24.04
    container: docker.io/library/ubuntu:22.04@sha256:deadbeef
    steps:
      - uses: {PINNED_ACTION}
""",
                "NOT DIGEST-PINNED",
            ),
        ]

        for label, content, needle in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix=f"pin-{label}-") as tmp:
                    (Path(tmp) / "wf.yml").write_text(content, encoding="utf-8")
                    result = run_checker(Path(tmp))
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn(needle, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

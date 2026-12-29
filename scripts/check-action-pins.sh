#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Enforce SHA-pinning of every GitHub Action `uses:` reference and immutable
# `@sha256:<64-hex>` digest pinning of every workflow container image reference
# (`container:`, `services:`, and `docker run` / `podman run` in `run:` steps).
# There are no exceptions, first-party or third-party.
#
# Why this exists instead of GitHub's native "require actions pinned to a
# full-length commit SHA" repo setting: that setting applies to ALL actions
# with no exception mechanism (confirmed against GitHub docs 2026-07) and does
# not inspect workflow container images. While the SLSA provenance generator
# was in use, this script carved out exactly one tag-referenced exception,
# because the generator's own L3 security model requires its reusable workflow
# to be referenced by an @vX.Y.Z tag; the release workflow now attests with
# GitHub artifact attestations instead, so every reference is SHA-pinned and
# the exception is retired. The script stays because it runs on every push and
# PR and names each offending reference.
set -euo pipefail

WORKFLOW_DIR="${1:-.github/workflows}"

# Discovery has to be counted and its status checked, not assumed. Reading the
# matches from a process substitution hid both: `while ... done < <(grep ...)`
# runs the loop zero times when grep matches nothing, and a process
# substitution's exit status is invisible to `set -e` and pipefail, so the
# script printed success having examined no references at all. That is reachable
# without anyone touching this file: reformatting to `uses :`, moving steps into
# generated YAML, or a rename of the workflows directory all produce it.
#
# grep is therefore run as its own command whose status is inspected: 0 is
# matches, 1 is a clean no-match, and anything above that is a read error, which
# means an unknown share of the workflows went unexamined.
refs="$(mktemp)"
trap 'rm -f "$refs"' EXIT

grep_status=0
grep -rnE '^[[:space:]]*(-[[:space:]]+)?uses:' "$WORKFLOW_DIR" > "$refs" || grep_status=$?

if [ "$grep_status" -gt 1 ]; then
  echo "Search over $WORKFLOW_DIR failed (grep exited $grep_status)."
  echo "Some workflows were not read, so nothing here can be called pinned."
  exit 1
fi

seen=0
fail=0
while IFS= read -r line; do
  seen=$((seen + 1))
  file="${line%%:*}"
  rest="${line#*:}"
  # The reference is the token after `uses:` (strip a leading `- `).
  ref="$(printf '%s' "$rest" | sed -E 's/.*uses:[[:space:]]*//; s/[[:space:]]+#.*//; s/[[:space:]]*$//')"
  [ -z "$ref" ] && continue
  # Local actions (./path) carry no external supply-chain risk.
  case "$ref" in
    ./*) continue ;;
  esac
  # Everything else must be owner/repo(/path)@<40-hex-sha>.
  if ! printf '%s' "$ref" | grep -E '@[0-9a-f]{40}$' >/dev/null; then
    echo "NOT SHA-PINNED: $file -> $ref"
    fail=1
  fi
done < "$refs"

if [ "$seen" -eq 0 ]; then
  echo "No 'uses:' references found under $WORKFLOW_DIR."
  echo "Every workflow here uses at least one action, so finding none means the"
  echo "search stopped matching, not that the repository stopped using actions."
  exit 1
fi

if ! python3 -B - "$WORKFLOW_DIR" <<'PY'
from pathlib import Path
import re
import shlex
import sys
import yaml

DIGEST_RE = re.compile(r"^[^\s'\"]+@sha256:[0-9a-f]{64}$")
MATRIX_EXPR_RE = re.compile(r"^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$")
ENV_VAR_RE = re.compile(r"^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$")
ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

# Options to `docker run` / `podman run` that take a separate argument token
# when not written as `--flag=value`.
RUN_VALUE_FLAGS = frozenset({
    "-a", "--attach",
    "--add-host", "--annotation", "--arch",
    "--blkio-weight", "--blkio-weight-device",
    "--cap-add", "--cap-drop", "--cgroup-parent", "--cgroupns", "--cidfile",
    "--cpu-period", "--cpu-quota", "--cpu-rt-period", "--cpu-rt-runtime",
    "-c", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems",
    "--device", "--device-cgroup-rule", "--device-read-bps",
    "--device-read-iops", "--device-write-bps", "--device-write-iops",
    "--dns", "--dns-option", "--dns-search", "--domainname",
    "--entrypoint", "-e", "--env", "--env-file", "--expose",
    "--gidmap", "--gpus", "--group-add",
    "--health-cmd", "--health-interval", "--health-retries",
    "--health-start-interval", "--health-start-period", "--health-timeout",
    "-h", "--hostname",
    "--ip", "--ip6", "--ipc", "--isolation",
    "--kernel-memory",
    "-l", "--label", "--label-file", "--link", "--link-local-ip",
    "--log-driver", "--log-opt",
    "--mac-address", "-m", "--memory", "--memory-reservation",
    "--memory-swap", "--memory-swappiness", "--mount",
    "--name", "--net", "--network", "--network-alias",
    "--oom-score-adj", "--os",
    "--pid", "--pids-limit", "--platform", "--pod", "-p", "--publish", "--pull",
    "--restart", "--runtime",
    "--secret", "--security-opt", "--shm-size", "--stop-signal",
    "--stop-timeout", "--storage-opt", "--subgidname", "--subuidname",
    "--sysctl",
    "--tmpfs", "--tz",
    "--uidmap", "--ulimit", "-u", "--user", "--userns", "--uts",
    "--variant", "-v", "--volume", "--volume-driver", "--volumes-from",
    "-w", "--workdir",
})

GLOBAL_VALUE_FLAGS = frozenset({
    "--config", "-c", "--context", "-H", "--host", "-l", "--log-level",
    "--root", "--runroot", "--storage-driver", "--storage-opt", "--tmpdir",
    "--url",
})

PULL_VALUE_FLAGS = frozenset({
    "--arch", "--authfile", "--cert-dir", "--creds", "--decryption-key",
    "--os", "--platform", "--policy", "--retry", "--retry-delay",
    "--signature-policy", "--variant",
})

LEAD_PREFIX_WORDS = frozenset({
    "then", "do", "else", "elif", "exec", "!", "time", "{", "(",
})

WRAPPER_WORDS = frozenset({"sudo", "env", "command"})

STMT_SEPS = frozenset({";", "&&", "||", "|", "\n", "&"})

HEREDOC_RE = re.compile(
    r"(?<!<)<<(?!<)(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|\\([A-Za-z0-9_.-]+)|([A-Za-z0-9_.-]+))"
)


def _find_unquoted_heredocs(line: str) -> list[tuple[str, bool]]:
    """Find heredoc redirections outside quotes and shell comments."""
    found: list[tuple[str, bool]] = []
    i = 0
    n = len(line)
    in_single = False
    in_double = False
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1].isspace()):
            break
        if ch == "<":
            m = HEREDOC_RE.match(line, i)
            if m:
                strip_tabs = m.group(1) == "-"
                delim = next(g for g in m.groups()[1:] if g is not None)
                found.append((delim, strip_tabs))
                i = m.end()
                continue
        i += 1
    return found


def strip_heredocs(script: str) -> str:
    """Remove heredoc bodies so literal prose/apostrophes inside them do not confuse shlex."""
    out: list[str] = []
    pending: list[tuple[str, bool]] = []
    skipped: list[str] = []
    for line in script.splitlines():
        if pending:
            delim, strip_tabs = pending[0]
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate == delim:
                pending.pop(0)
                if not pending:
                    skipped.clear()
            else:
                skipped.append(line)
            continue
        out.append(line)
        pending.extend(_find_unquoted_heredocs(line))
    if pending:
        out.extend(skipped)
    return "\n".join(out) + ("\n" if script.endswith("\n") else "")


def resolve_matrix_values(job: dict, key: str) -> list[str]:
    matrix = (job.get("strategy") or {}).get("matrix")
    if not isinstance(matrix, dict):
        return []
    values: list[str] = []
    direct = matrix.get(key)
    if isinstance(direct, list):
        values.extend(str(item) for item in direct)
    includes = matrix.get("include")
    if isinstance(includes, list):
        for entry in includes:
            if isinstance(entry, dict) and key in entry:
                values.append(str(entry[key]))
    return values


def check_image_ref(file: Path, context: str, ref: object, job: dict, errors: list[str]) -> int:
    if not isinstance(ref, str) or not ref.strip():
        errors.append(f"NOT DIGEST-PINNED: {file} ({context}) -> {ref!r}")
        return 1
    ref = ref.strip()
    match = MATRIX_EXPR_RE.match(ref)
    if match:
        key = match.group(1)
        resolved = resolve_matrix_values(job, key)
        if not resolved:
            errors.append(
                f"UNRESOLVABLE CONTAINER EXPRESSION: {file} ({context}) -> {ref}"
            )
            return 1
        for value in resolved:
            if not DIGEST_RE.match(value):
                errors.append(
                    f"NOT DIGEST-PINNED: {file} ({context}, matrix.{key}) -> {value}"
                )
        return len(resolved)
    if "${{" in ref:
        errors.append(f"UNRESOLVABLE CONTAINER EXPRESSION: {file} ({context}) -> {ref}")
        return 1
    if not DIGEST_RE.match(ref):
        errors.append(f"NOT DIGEST-PINNED: {file} ({context}) -> {ref}")
    return 1


def extract_run_images(script: str, env_map: dict[str, str]) -> list[tuple[str, str]]:
    """Return list of (raw_token, resolved_value) for docker/podman run/create/pull calls."""
    normalized = strip_heredocs(script).replace("\\\n", " ")
    lex = shlex.shlex(normalized, posix=True, punctuation_chars=";&|\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = "#"
    tokens = list(lex)

    found: list[tuple[str, str]] = []
    local_vars = dict(env_map)

    # Split into simple commands on statement separators.
    cmds: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok in STMT_SEPS:
            if cur:
                cmds.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        cmds.append(cur)

    for cmd in cmds:
        idx = 0
        # Handle shell control keywords, variable assignments, and command wrappers.
        while idx < len(cmd):
            tok = cmd[idx]
            if tok in LEAD_PREFIX_WORDS:
                idx += 1
                continue
            m = ASSIGN_RE.match(tok)
            if m:
                local_vars[m.group(1)] = m.group(2)
                idx += 1
                continue
            if tok == "export" and idx + 1 < len(cmd):
                for assign_tok in cmd[idx + 1 :]:
                    am = ASSIGN_RE.match(assign_tok)
                    if am:
                        local_vars[am.group(1)] = am.group(2)
                idx = len(cmd)
                break
            if tok in WRAPPER_WORDS:
                idx += 1
                while idx < len(cmd) and (cmd[idx].startswith("-") or ASSIGN_RE.match(cmd[idx])):
                    am = ASSIGN_RE.match(cmd[idx])
                    if am:
                        local_vars[am.group(1)] = am.group(2)
                    idx += 1
                continue
            break
        if idx >= len(cmd) or cmd[idx] not in ("docker", "podman"):
            continue
        idx += 1
        # Skip global docker/podman flags before subcommand.
        while idx < len(cmd) and cmd[idx].startswith("-"):
            flag = cmd[idx]
            idx += 1
            if "=" not in flag and flag in GLOBAL_VALUE_FLAGS and idx < len(cmd):
                idx += 1
        if idx >= len(cmd) or cmd[idx] not in ("run", "create", "pull"):
            continue
        subcmd = cmd[idx]
        value_flags = PULL_VALUE_FLAGS if subcmd == "pull" else RUN_VALUE_FLAGS
        idx += 1
        # Skip subcommand flags until the image operand.
        while idx < len(cmd):
            tok = cmd[idx]
            if tok == "--":
                idx += 1
                break
            if not tok.startswith("-") or tok == "-":
                break
            idx += 1
            if "=" not in tok and tok in value_flags and idx < len(cmd):
                idx += 1
        if idx < len(cmd):
            raw = cmd[idx]
            var_match = ENV_VAR_RE.match(raw)
            if var_match:
                var_name = var_match.group(1) or var_match.group(2)
                resolved = local_vars.get(var_name, "")
            else:
                resolved = raw
            found.append((raw, resolved))
    return found


wf_dir = Path(sys.argv[1])
files = sorted(
    p for p in wf_dir.rglob("*") if p.is_file() and p.suffix in (".yml", ".yaml")
)
if not files:
    print(f"No workflow YAML files found under {wf_dir}.", file=sys.stderr)
    sys.exit(1)

seen_images = 0
errors: list[str] = []

for wf_file in files:
    try:
        doc = yaml.safe_load(wf_file.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"FAILED TO PARSE YAML: {wf_file} -> {exc}")
        continue
    if not isinstance(doc, dict):
        continue
    wf_env = {
        str(k): str(v)
        for k, v in (doc.get("env") or {}).items()
        if v is not None
    } if isinstance(doc.get("env"), dict) else {}

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        continue
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_env = dict(wf_env)
        if isinstance(job.get("env"), dict):
            for k, v in job["env"].items():
                if v is not None:
                    job_env[str(k)] = str(v)

        if "container" in job and job["container"] is not None:
            container = job["container"]
            image = container.get("image") if isinstance(container, dict) else container
            seen_images += check_image_ref(wf_file, f"jobs.{job_id}.container", image, job, errors)

        services = job.get("services")
        if isinstance(services, dict):
            for svc_id, svc in services.items():
                image = svc.get("image") if isinstance(svc, dict) else svc
                seen_images += check_image_ref(
                    wf_file, f"jobs.{job_id}.services.{svc_id}", image, job, errors
                )

        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step_idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            run_body = step.get("run")
            if not isinstance(run_body, str):
                continue
            step_env = dict(job_env)
            if isinstance(step.get("env"), dict):
                for k, v in step["env"].items():
                    if v is not None:
                        step_env[str(k)] = str(v)
            step_label = step.get("name") or f"step[{step_idx}]"
            try:
                images = extract_run_images(run_body, step_env)
            except ValueError as exc:
                errors.append(
                    f"FAILED TO PARSE RUN SCRIPT: {wf_file} (jobs.{job_id}.{step_label}) -> {exc}"
                )
                continue
            for raw, resolved in images:
                seen_images += 1
                if not resolved or not DIGEST_RE.match(resolved):
                    detail = f"{raw} (resolved: {resolved!r})" if raw != resolved else raw
                    errors.append(
                        f"NOT DIGEST-PINNED: {wf_file} (jobs.{job_id}.{step_label}) -> {detail}"
                    )

if seen_images == 0:
    print(f"No workflow container image references found under {wf_dir}.")
    print("Expected pinned container images in the workflows; finding none means")
    print("the scanner stopped matching.")
    sys.exit(1)

if errors:
    for err in errors:
        print(err)
    print()
    print("All workflow container images must be pinned by @sha256:<64-hex> digest.")
    sys.exit(1)

print(f"All {seen_images} workflow container image references are digest-pinned.")
PY
then
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo
  echo "All actions must be SHA-pinned and all workflow container images must be digest-pinned."
  exit 1
fi
echo "All $seen action references are SHA-pinned."

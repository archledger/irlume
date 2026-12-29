#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# Run a test command and fail if it did not actually run the tests it selected.
#
# `cargo test <names>` and `cargo test -- --ignored <prefix>` exit 0 when the
# filter matches nothing. Renaming or deleting a test therefore does not break
# the lane that selects it by name; it silently converts that lane into a no-op
# that keeps reporting success. The hardware lanes are the worst case, because
# those tests cannot run anywhere else, so nothing else would notice them
# disappearing. It also corrupts the coverage ratchet: fewer tests run, coverage
# falls, and the floor gets lowered to accommodate a lane that stopped working.
#
# Usage:
#   scripts/run-tests-guarded.sh --min N -- <command> [args...]
#   scripts/run-tests-guarded.sh --require a,b,c [--require d ...] [--min N] -- <command> [args...]
#   scripts/run-tests-guarded.sh --self-test
#
# --min asserts that at least N tests passed. Use it for prefix filters
# (`--ignored loopback_`) and whole-package selections, where the exact set is
# expected to grow.
#
# --require asserts that each named test appears in the run as a pass. Use it
# wherever the workflow names tests explicitly: a count alone is not enough
# there, because renaming one test while adding another keeps the total intact
# and hides the loss. The contract for those lanes is the named set, not the
# size of the set. --require may be repeated; every flag adds its names to one
# set, so `--require a --require b,c` requires all three. An empty name, a name
# with whitespace and a name given twice are usage errors.
#
# The command runs through this script rather than the assertion being a
# separate step against a log file, so the two cannot drift apart: there is no
# way to add an invocation and forget its guard, and pipefail handling lives
# here instead of depending on every caller to remember it.
#
# The expected values are hand-maintained on purpose. Deriving them from
# `cargo test -- --list` was considered and rejected: a renamed test drops out
# of the listing and out of the run by the same amount, so a derived expectation
# would move with the damage and detect nothing. Listing through `cargo llvm-cov`
# would also run instrumented binaries and add their startup to the coverage
# profile. The numbers have value only because a human wrote them down
# separately from the test names.

set -uo pipefail

# Anchored on purpose. An unanchored match would also count a summary line that
# a test printed as part of its own output.
readonly SUMMARY_RE='^test result: ok\. [0-9]+ passed;'

usage() {
  cat >&2 <<'EOF'
usage: run-tests-guarded.sh --min N -- <command> [args...]
       run-tests-guarded.sh --require a,b,c [--require d ...] [--min N] -- <command> [args...]
       run-tests-guarded.sh --self-test
EOF
}

# Discard only complete leading CSI controls when parsing, not arbitrary text
# prefixes or escape sequences within a result. Crossterm's mouse cleanup can
# share a line with libtest. The raw stream and captured log remain unchanged.
without_terminal_prefixes() {
  awk '
    BEGIN { prefix = "^" sprintf("%c", 27) "\\[[0-?]*[ -/]*[@-~]" }
    { while (match($0, prefix)) $0 = substr($0, RLENGTH + 1); print }
  '
}

# Sum the `passed` counts across every test binary in a run.
#
# A single invocation can produce several summary lines: one per test target,
# plus one for doctests. Only `ok.` summaries match; a failing binary prints
# "test result: FAILED." and is deliberately excluded, though in practice a
# non-zero exit status is reported before the count is ever consulted.
count_passed() {
  without_terminal_prefixes | grep -E "$SUMMARY_RE" | grep -oE '[0-9]+ passed' | grep -oE '^[0-9]+' \
    | awk '{s+=$1} END {print s+0}'
}

# libtest writes one line per passing test:
#   test keyring::tests::arm_and_unseal_roundtrip ... ok
#
# Emit each passing test twice, as its full path and as its final component, so
# a workflow can name either form.
passed_names() {
  without_terminal_prefixes < "$1" | sed -n 's/^test \([^ ]*\) \.\.\. ok$/\1/p' \
    | awk '{print; sub(/.*::/, ""); print}'
}

# Compared as a whole fixed string, never as a regex or a substring. A substring
# test would accept arm_and_unseal_roundtrip_v2 for a required
# arm_and_unseal_roundtrip, which is the rename this mode exists to catch, and
# it would also let a metacharacter in a future test name change the match.
ran_as_pass() {
  local name="$1" log="$2"
  # Drain the producer even after a match. grep -q can close this pipe early,
  # making a large successful run fail with SIGPIPE under pipefail.
  passed_names "$log" | grep -xF "$name" >/dev/null
}

self_test() {
  local failures=0 n=0

  # Drive the real script as a subprocess with a stand-in command, so these
  # exercise the whole path (pipefail, tee, exit status, parse), not just the
  # parser in isolation.
  expect() {
    local desc="$1" want="$2"
    shift 2
    local got
    n=$((n + 1))
    "$@" >/dev/null 2>&1
    got=$?
    if [ "$got" -eq "$want" ]; then
      printf '  ok   %s\n' "$desc"
    else
      printf '  FAIL %s (want exit %s, got %s)\n' "$desc" "$want" "$got"
      failures=$((failures + 1))
    fi
  }

  # printf is the stand-in "test command"; %s keeps each fixture verbatim.
  echo "== run-tests-guarded self-test =="
  echo "-- count mode --"

  expect "exact count meets the minimum" 0 \
    "$0" --min 6 -- printf '%s' 'test result: ok. 6 passed; 0 failed; 0 ignored'

  expect "more tests than expected still passes" 0 \
    "$0" --min 6 -- printf '%s' 'test result: ok. 9 passed; 0 failed; 0 ignored'

  expect "one test short fails" 1 \
    "$0" --min 6 -- printf '%s' 'test result: ok. 5 passed; 0 failed; 0 ignored'

  # The bug this script exists for.
  expect "zero-match filter fails instead of passing green" 1 \
    "$0" --min 6 -- printf '%s' 'running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 114 filtered out'

  expect "counts sum across several test binaries" 0 \
    "$0" --min 16 -- printf '%s' 'test result: ok. 9 passed; 0 failed
test result: ok. 7 passed; 0 failed'

  expect "a doctest summary counts toward the total" 0 \
    "$0" --min 3 -- printf '%s' 'test result: ok. 2 passed; 0 failed
   Doc-tests irlume-core
test result: ok. 1 passed; 0 failed'

  expect "no summary at all fails" 1 \
    "$0" --min 1 -- printf '%s' 'error: could not compile irlume-core'

  expect "a failed run is not counted as passes" 1 \
    "$0" --min 3 -- printf '%s' 'test result: FAILED. 3 passed; 1 failed; 0 ignored'

  expect "the running-N-tests line is not counted" 1 \
    "$0" --min 4 -- printf '%s' 'running 4 tests

test result: ok. 2 passed; 0 failed; 2 ignored'

  # A test that prints a summary-shaped line must not inflate the total. This is
  # why the pattern is anchored.
  expect "a summary line printed by a test is not counted" 1 \
    "$0" --min 6 -- printf '%s' 'stdout: test result: ok. 99 passed; 0 failed
test result: ok. 1 passed; 0 failed'

  echo "-- require mode --"

  expect "every required name ran" 0 \
    "$0" --require alpha,beta -- printf '%s' 'test m::tests::alpha ... ok
test m::tests::beta ... ok

test result: ok. 2 passed; 0 failed'

  # A full workspace emits more than a pipe buffer of names. grep -q exits
  # early on a match and SIGPIPE kills its producer under pipefail, turning a
  # real pass near the start or middle into a reported missing test.
  expect "required names survive output larger than a pipe buffer" 0 \
    "$0" --require case_0,case_5000,case_9999 --min 10000 -- awk '
      BEGIN {
        for (i=0; i<10000; i++) printf "test m::tests::case_%d ... ok\n", i
        print "test result: ok. 10000 passed; 0 failed"
      }'
  expect "a large passing run still refuses an absent required name" 1 \
    "$0" --require missing --min 10000 -- awk '
      BEGIN {
        for (i=0; i<10000; i++) printf "test m::tests::case_%d ... ok\n", i
        print "test result: ok. 10000 passed; 0 failed"
      }'

  # The case a count cannot catch: one renamed away, one added, total unchanged.
  expect "a renamed test is caught even when the total is unchanged" 1 \
    "$0" --require alpha,beta -- printf '%s' 'test m::tests::alpha ... ok
test m::tests::gamma ... ok

test result: ok. 2 passed; 0 failed'

  # A required name must match a whole test name, not a piece of a longer one.
  # Accepting the longer name would pass the exact rename this mode catches.
  expect "a longer test name does not satisfy a required shorter one" 1 \
    "$0" --require arm_and_unseal_roundtrip -- printf '%s' 'test keyring::tests::arm_and_unseal_roundtrip_v2 ... ok

test result: ok. 1 passed; 0 failed'

  expect "a required name may be given as its full module path" 0 \
    "$0" --require keyring::tests::alpha -- printf '%s' 'test keyring::tests::alpha ... ok

test result: ok. 1 passed; 0 failed'

  # The name is compared as data, so a metacharacter cannot widen the match.
  expect "a required name is not treated as a regex" 1 \
    "$0" --require 'a.pha' -- printf '%s' 'test m::tests::alpha ... ok

test result: ok. 1 passed; 0 failed'

  expect "a required test that was ignored rather than run fails" 1 \
    "$0" --require alpha,beta -- printf '%s' 'test m::tests::alpha ... ok
test m::tests::beta ... ignored

test result: ok. 1 passed; 0 failed; 1 ignored'

  # Regression: the real-TPM lane failed on this. A C library writing to stderr
  # from inside a passing test lands between the "... " and the "ok", so a merged
  # stream splits the result line and the test looks like it never ran. Only
  # stdout is parsed, which puts the two halves back together.
  expect "stderr written mid-line does not hide a passing test" 0 \
    "$0" --require alpha -- sh -c '
      printf "test m::tests::alpha ... "
      printf "WARNING:esys:Esys_Load() Received TPM Error\n" >&2
      printf "ok\n"
      printf "\ntest result: ok. 1 passed; 0 failed\n"'

  # Crossterm may disable mouse reporting on stdout without a newline before
  # libtest writes the next result. Keep these real terminal-prefix shapes.
  expect "terminal prefixes do not hide required passing names" 0 \
    "$0" --require alpha,beta -- printf '%b' '\033[?1006l\033[?1015ltest m::tests::alpha ... ok\n\033[?1003l\033[?1002l\033[?1000h\033[?1006htest m::tests::beta ... ok\n\ntest result: ok. 2 passed; 0 failed\n'
  expect "a terminal-prefixed summary still counts" 0 \
    "$0" --min 2 -- printf '%b' '\033[?1006ltest result: ok. 2 passed; 0 failed\n'
  expect "terminal prefixes cannot substitute a different required name" 1 \
    "$0" --require alpha -- printf '%b' '\033[?1006ltest m::tests::alpha_extra ... ok\ntest result: ok. 1 passed; 0 failed\n'
  expect "terminal prefixes do not turn ignored tests into passes" 1 \
    "$0" --require alpha -- printf '%b' '\033[?1006ltest m::tests::alpha ... ignored\ntest result: ok. 1 passed; 0 failed\n'
  expect "text before a terminal-prefixed result is not accepted" 1 \
    "$0" --require alpha -- printf '%b' 'stdout: \033[?1006ltest m::tests::alpha ... ok\ntest result: ok. 1 passed; 0 failed\n'
  expect "terminal prefixes do not remove a text prefix" 1 \
    "$0" --min 2 -- printf '%b' '\033[?1006lstdout: test result: ok. 2 passed; 0 failed\n'
  expect "an incomplete terminal prefix is not accepted" 1 \
    "$0" --require alpha -- printf '%b' '\033[?1006test m::tests::alpha ... ok\ntest result: ok. 1 passed; 0 failed\n'
  expect "terminal-prefixed output preserves command failure" 101 \
    "$0" --require alpha -- sh -c 'printf "\033[?1006ltest m::tests::alpha ... ok\ntest result: ok. 1 passed; 0 failed\n"; exit 101'

  local terminal_output
  terminal_output="$("$0" --require alpha -- printf '%b' '\033[?1006ltest m::tests::alpha ... ok\ntest result: ok. 1 passed; 0 failed\n')"
  n=$((n + 1))
  if [[ "$terminal_output" == $'\033[?1006ltest '* ]]; then
    printf '  ok   terminal controls remain in the raw output\n'
  else
    printf '  FAIL terminal controls remain in the raw output\n'
    failures=$((failures + 1))
  fi

  expect "require implies its own minimum count" 1 \
    "$0" --require alpha,beta,gamma -- printf '%s' 'test m::tests::alpha ... ok
test m::tests::beta ... ok
test m::tests::gamma ... ok

test result: ok. 2 passed; 0 failed'

  # Workflows name one test per flag. Every flag adds to the set; keeping only
  # the last one would check a single name and let the others go missing.
  expect "each repeated --require flag names a required test" 1 \
    "$0" --require alpha --require beta -- printf '%s' 'test m::tests::beta ... ok

test result: ok. 1 passed; 0 failed'

  expect "repeated --require flags pass when every named test ran" 0 \
    "$0" --require alpha --require beta -- printf '%s' 'test m::tests::alpha ... ok
test m::tests::beta ... ok

test result: ok. 2 passed; 0 failed'

  expect "a list and a single --require flag combine into one set" 1 \
    "$0" --require alpha,beta --require gamma -- printf '%s' 'test m::tests::beta ... ok
test m::tests::gamma ... ok

test result: ok. 2 passed; 0 failed'

  expect "repeated --require flags imply their combined minimum count" 1 \
    "$0" --require alpha --require beta,gamma -- printf '%s' 'test m::tests::alpha ... ok
test m::tests::beta ... ok
test m::tests::gamma ... ok

test result: ok. 2 passed; 0 failed'

  # The count meets the combined minimum here, so only the name check can fail.
  expect "a name from an earlier --require flag is checked, not only counted" 1 \
    "$0" --require alpha --require beta -- printf '%s' 'test m::tests::gamma ... ok
test m::tests::beta ... ok

test result: ok. 2 passed; 0 failed'

  echo "-- exit status and output --"

  # A non-zero exit from the command under test must survive, and must win over
  # the count check, so a genuine test failure is never reported as a count
  # problem.
  expect "the command's own exit status is preserved" 101 \
    "$0" --min 1 -- sh -c 'echo "test result: ok. 5 passed;"; exit 101'

  expect "a failing command reports its status, not a count error" 101 \
    "$0" --min 99 -- sh -c 'echo "test result: ok. 5 passed;"; exit 101'

  local passthrough
  passthrough="$("$0" --min 1 -- printf 'test result: ok. 1 passed;\n' 2>/dev/null)"

  n=$((n + 1))
  if printf '%s' "$passthrough" | grep -F 'test result: ok. 1 passed;' >/dev/null; then
    printf '  ok   %s\n' "command output is passed through to stdout"
  else
    printf '  FAIL %s\n' "command output is passed through to stdout"
    failures=$((failures + 1))
  fi

  # The confirmation line is the only evidence in a CI log that the guard ran at
  # all. Without it, a guard someone deleted looks exactly like a passing one.
  n=$((n + 1))
  if printf '%s' "$passthrough" | grep -F 'run-tests-guarded: 1 test(s) passed' >/dev/null; then
    printf '  ok   %s\n' "the observed count is reported for the log"
  else
    printf '  FAIL %s\n' "the observed count is reported for the log"
    failures=$((failures + 1))
  fi

  echo "-- argument handling --"

  expect "no arguments is a usage error" 2 "$0"
  expect "a missing -- separator is a usage error" 2 "$0" --min 1 true
  expect "an empty command after -- is a usage error" 2 "$0" --min 1 --
  expect "a non-numeric minimum is a usage error" 2 "$0" --min abc -- true
  expect "neither --min nor --require is a usage error" 2 "$0" -- true
  expect "an unknown option is a usage error" 2 "$0" --nope 1 -- true

  # A stray comma must be refused, not quietly shrink the required set.
  expect "a trailing comma in --require is a usage error" 2 "$0" --require a, -- true
  expect "a doubled comma in --require is a usage error" 2 "$0" --require a,,b -- true
  expect "a leading comma in --require is a usage error" 2 "$0" --require ,a -- true

  # An empty flag is refused wherever it falls, not dropped from the set. --min
  # keeps each run valid without it, so only the empty-name check can fail.
  expect "an empty --require flag before another is a usage error" 2 \
    "$0" --require '' --require alpha --min 1 -- printf '%s' 'test m::tests::alpha ... ok

test result: ok. 1 passed; 0 failed'
  expect "an empty --require flag after another is a usage error" 2 \
    "$0" --require alpha --require '' --min 1 -- printf '%s' 'test m::tests::alpha ... ok

test result: ok. 1 passed; 0 failed'
  expect "a lone empty --require flag is a usage error even with --min" 2 \
    "$0" --require '' --min 1 -- printf '%s' 'test m::tests::alpha ... ok

test result: ok. 1 passed; 0 failed'

  # Test names hold no whitespace. A line break would also end the split early
  # and drop every name after it, so a passing alpha would hide zeta and beta.
  expect "a line break in a --require value is a usage error" 2 \
    "$0" --require 'alpha
zeta' --require beta -- printf '%s' 'test m::tests::alpha ... ok

test result: ok. 1 passed; 0 failed'
  expect "a space in a --require value is a usage error" 2 \
    "$0" --require 'alpha beta' -- true

  # A name given twice raises the implied minimum past the distinct tests, and
  # the resulting count error would point away from the real mistake.
  expect "a name given in two --require flags is a usage error" 2 \
    "$0" --require alpha --require alpha -- printf '%s' 'test m::tests::alpha ... ok

test result: ok. 1 passed; 0 failed'
  expect "a name repeated in one --require list is a usage error" 2 \
    "$0" --require alpha,alpha -- printf '%s' 'test m::tests::alpha ... ok

test result: ok. 1 passed; 0 failed'

  # A test named "terse" or "json" is a legitimate filter, not a format request.
  expect "a test named terse is not mistaken for an output format" 0 \
    "$0" --min 1 -- sh -c 'echo "$@"; printf "\ntest result: ok. 1 passed; 0 failed\n"' _ cargo test terse

  # A harness whose output this cannot parse must say so, rather than report
  # zero tests and look like the very bug it is guarding against.
  expect "nextest is rejected rather than silently parsed as zero" 2 \
    "$0" --min 1 -- cargo nextest run
  expect "nextest behind a +toolchain selector is still rejected" 2 \
    "$0" --min 1 -- cargo +nightly nextest run
  # The rejection is of the cargo SUBCOMMAND, not of the word. Filtering for a
  # test named "nextest" is a legitimate run and must not be refused.
  expect "a test named nextest is a filter, not the nextest harness" 0 \
    "$0" --min 1 -- sh -c 'echo "$@"; printf "\ntest result: ok. 1 passed; 0 failed\n"' _ cargo test nextest
  expect "a JSON test format is rejected" 2 \
    "$0" --min 1 -- cargo test -- --format json

  echo
  if [ "$failures" -eq 0 ]; then
    echo "self-test: $n/$n passed"
    return 0
  fi
  echo "self-test: $failures of $n FAILED"
  return 1
}

if [ "${1-}" = "--self-test" ]; then
  self_test
  exit $?
fi

expected_min=""
require_csv=""

while [ $# -gt 0 ]; do
  case "$1" in
    --min)
      [ $# -ge 2 ] || { usage; exit 2; }
      expected_min="$2"
      shift 2
      ;;
    --require)
      [ $# -ge 2 ] || { usage; exit 2; }
      # Every flag adds to one set. A value that is empty or holds whitespace is
      # refused rather than dropped: test names have neither, and a line break
      # would end the split below early and lose every name after it.
      case "$2" in
        '')
          echo "error: --require needs a test name, got an empty value" >&2
          exit 2
          ;;
        *[[:space:]]*)
          printf 'error: a --require name cannot contain whitespace: %q\n' "$2" >&2
          exit 2
          ;;
      esac
      require_csv="${require_csv:+$require_csv,}$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage
      exit 2
      ;;
  esac
done

if [ $# -eq 0 ]; then
  echo "error: no command given (did you forget the -- separator?)" >&2
  usage
  exit 2
fi

required=()
if [ -n "$require_csv" ]; then
  # Checked on the raw string, because `read -a` discards a trailing empty
  # field: splitting "a," yields exactly one element, so the stray comma would
  # be invisible afterwards.
  #
  # Rejected rather than tolerated. A stray comma left behind by an edit that
  # also deleted a name would otherwise shrink the required set without saying
  # so, which is the same silent weakening this script exists to prevent.
  case "$require_csv" in
    ,* | *, | *,,*)
      echo "error: --require contains an empty name (stray or doubled comma): '$require_csv'" >&2
      exit 2
      ;;
  esac
  IFS=',' read -r -a required <<< "$require_csv"

  # A name given twice raises the implied minimum past the number of distinct
  # tests, so the run would fail on a count that hides the real mistake.
  duplicates="$(printf '%s\n' "${required[@]}" | LC_ALL=C sort | LC_ALL=C uniq -d)"
  if [ -n "$duplicates" ]; then
    echo "error: --require names a test more than once: ${duplicates//$'\n'/ }" >&2
    exit 2
  fi
fi

if [ -z "$expected_min" ] && [ ${#required[@]} -eq 0 ]; then
  echo "error: one of --min or --require is required" >&2
  usage
  exit 2
fi

# Naming the set also fixes its size; the count check then covers the case where
# a required test somehow passes twice while another vanishes.
if [ -z "$expected_min" ]; then
  expected_min="${#required[@]}"
fi

case "$expected_min" in
  '' | *[!0-9]*)
    echo "error: --min must be a non-negative integer, got '$expected_min'" >&2
    usage
    exit 2
    ;;
esac

# This parses libtest's default human-readable output. A harness or format that
# does not produce it would yield zero and fail, which looks identical to the
# silent-no-op bug being guarded against. Refuse up front instead, so the error
# names the real cause.
# Only the option itself is matched. Testing for a bare "json" or "terse"
# anywhere in the command would reject a legitimate run that happens to filter
# for a test of that name.
for arg in "$@"; do
  case "$arg" in
    --format | --format=*)
      echo "error: this guard requires libtest's default output format" >&2
      exit 2
      ;;
  esac
done

# nextest is rejected as a cargo SUBCOMMAND, not as any argument spelled that
# way: `cargo test nextest` is a legitimate filter for a test of that name and
# must run. The subcommand is the first argument after `cargo` that is not a
# +toolchain selector, so `cargo +nightly nextest run` is still caught.
if [ "${1:-}" = "cargo" ]; then
  for arg in "${@:2}"; do
    case "$arg" in
      +*) continue ;;
      nextest)
        echo "error: nextest output is not parsed by this guard; it needs its own check" >&2
        exit 2
        ;;
      *) break ;;
    esac
  done
fi

log="$(mktemp)"
# shellcheck disable=SC2064  # $log is expanded now on purpose; it never changes.
trap "rm -f '$log'" EXIT

# Localised output would break the anchored patterns above.
export LC_ALL=C

# Only stdout is captured. libtest writes its per-test lines and its summary to
# stdout, while cargo's progress and any C library diagnostics go to stderr, so
# merging the two corrupts the very lines this parses. The real-TPM lane proved
# it: tss2-esys writes warnings from inside a passing test, landing between the
# "... " and the "ok" of that test's result line and splitting it in three. All
# six tests passed and the guard reported two missing.
#
# stderr is left on the script's own stderr, so it still streams live and still
# reaches the CI log; it is simply not part of what gets parsed.
"$@" | tee "$log"
statuses=("${PIPESTATUS[@]}")
command_status="${statuses[0]}"
tee_status="${statuses[1]}"

# A real failure is reported as itself. Reporting it as a count shortfall would
# send whoever reads the log hunting for a renamed test that does not exist.
if [ "$command_status" -ne 0 ]; then
  exit "$command_status"
fi

# A truncated log (full disk, closed pipe) would under-count and produce a
# confusing count failure, so it is reported as what it is.
if [ "$tee_status" -ne 0 ]; then
  echo "::error::could not capture test output (tee exited $tee_status); guard cannot verify the run" >&2
  exit 1
fi

missing=()
for name in ${required+"${required[@]}"}; do
  ran_as_pass "$name" "$log" || missing+=("$name")
done

if [ ${#missing[@]} -gt 0 ]; then
  echo "::error::these tests were selected but did not run and pass: ${missing[*]}" >&2
  echo "A filter that matches nothing still exits 0. Check for a renamed, removed" >&2
  echo "or newly-ignored test, or update the workflow if the change is intended." >&2
  exit 1
fi

ran="$(count_passed < "$log")"

if [ "$ran" -lt "$expected_min" ]; then
  echo "::error::expected at least $expected_min tests to pass, $ran did: $*" >&2
  echo "A filter that matches nothing still exits 0. Check for a renamed, removed" >&2
  echo "or newly-ignored test, or update the expected count if the change is intended." >&2
  exit 1
fi

echo "run-tests-guarded: $ran test(s) passed (expected at least $expected_min)"

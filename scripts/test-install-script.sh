#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# Tests the channel scripts/install.sh chooses and what it prints when an
# install fails or succeeds, without the network or root. Stand-ins first on
# PATH log what they are asked. A copy of the script reads a fixture for
# /etc/os-release and adds test-only self-signals at exact handoff boundaries;
# a second copy of that one calls fetch_verified instead of main on its last
# line. Real gzip and grep judge
# a real gzipped index, so a check of the wrong thing still fails here.
# Every run keeps its exit status, and its stdout stays empty: install.sh's
# own lines go to stderr.
#
#   bash scripts/test-install-script.sh
#
# The copies run under the first `sh` on PATH (dash on Ubuntu, bash on
# Fedora); put a directory holding an `sh` link to another shell first on
# PATH to run them under that shell.
#
# Checked, on Ubuntu:
#   - a PPA that lists irlume for this series is added
#   - a series the PPA has no index for (HTTP 404) never gets it added: on one
#     with no Release file either, the source fails every later `apt update`
#   - an index that does not list irlume (a Release file outlives a series'
#     packages) never gets it added either
#   - when the PPA cannot answer (offline, or bytes that are not gzip), the
#     script still tries it, as an outage should not change the channel
#   - a transient HTTP 429/500/503 is the same: a server error is not proof
#     the PPA has no such series, so the script still tries it
#   - a curl that exits on an HTTP error without reporting a code never gets
#     the PPA added either: it cannot prove the series exists, and a source
#     apt cannot use outlives this script. Defensive only: known curl
#     versions report the code on -f errors, so no_code pins the contract
# Elsewhere:
#   - Debian and an Ubuntu derivative go straight to the release .deb, without
#     asking the PPA at all
# What it prints:
#   - an install that succeeds exits 0, says the machine side is ready, and
#     names no place to report a problem; neither does a run that finds
#     irlume already installed, which changes nothing and exits 0
#   - every failure exits non-zero (a die exits 1; a failing package command
#     keeps its own status, as apt-get's 100) and ends with where to report a
#     problem, once: a die at the first check (no sudo), a die (the release
#     cannot be fetched), a package command that fails with no die line of
#     the script's own (Arch's AUR helper, apt-get installing the release
#     .deb), and a signal that ends the release download but not the script's
#     shell
#   - a missing or bad signature, a key that cannot be imported and a
#     checksum mismatch also say not to override verification and name the
#     private route themselves, and never name the override variable
#   - a daemon that is not active after the install is named with its state,
#     or as unknown when systemctl gives none (no systemd), followed by where
#     to report; the exit status stays 0
#   - a Fedora Atomic VERSION_ID that is not a Fedora release number (44+,
#     44., 44..1) stops before any Copr repo is fetched
#   - a SHA256SUMS that holds a NUL byte, which grep reads as binary data
#     and prints no line of, so it gives no file name, stops the release
#     lane before the asset is fetched
# fetch_verified, called by itself from the second copy:
#   - a SHA256SUMS line its pattern selects whose name is not a plain file
#     name (one with a slash, . or ..) is refused before anything but
#     SHA256SUMS and its signature is fetched. No caller's pattern selects
#     such a name, so the test passes a match whose pattern does
# What it leaves:
#   - nothing in its temporary directory, which starts empty for every run:
#     not after a release download that is refused, breaks off or is
#     interrupted (SIGHUP, SIGINT, SIGTERM, each ending the run with 128 plus
#     its number) before a package job starts or after wait has reaped it,
#     a signature or checksum that does not verify, a release
#     .deb whose name gives no version, or a package command that fails
#     (apt-get on Debian), and not after an install, where
#     the caller removes the directory once the package manager has read the
#     verified file
#   - a TMPDIR that does not exist stops the release lane at its own die,
#     before anything is fetched
#   - the verified .deb, when SIGTERM ends the script's shell, and not
#     apt-get, while apt-get installs it: apt-get still finds the file
#   - a directory made at the download directory's path after the install
#     removed it: the script's exit removes only a directory it still holds
#
# Every run starts with SIGHUP, SIGINT and SIGTERM at their defaults, as in a
# terminal, whatever this harness inherited (a job started with nohup, or
# with & by a shell without job control, ignores some of them, and a shell
# cannot trap a signal ignored on entry); that needs `env --default-signal`
# (GNU coreutils 8.31 or newer).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
script="$root/scripts/install.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sed -e "s#^OS_RELEASE_ETC=\"/etc/os-release\"\$#OS_RELEASE_ETC=\"$work/os-release\"#" \
    -e "s#^OS_RELEASE_USR=\"/usr/lib/os-release\"\$#OS_RELEASE_USR=\"$work/usr-lib-os-release\"#" \
    -e "s#^OSTREE_BOOTED=\"/run/ostree-booted\"\$#OSTREE_BOOTED=\"$work/root/run/ostree-booted\"#" \
    -e "s#^YUM_REPOS_DIR=\"/etc/yum.repos.d\"\$#YUM_REPOS_DIR=\"$work/root/etc/yum.repos.d\"#" \
    -e "s#^MOUNTINFO_PATH=\"/proc/self/mountinfo\"\$#MOUNTINFO_PATH=\"$work/mountinfo\"#" \
    -e "s#^STEAMOS_READONLY_BIN=\"/usr/bin/steamos-readonly\"\$#STEAMOS_READONLY_BIN=\"$work/root/usr/bin/steamos-readonly\"#" \
    -e "s#^TRANSACTIONAL_UPDATE_SBIN=\"/usr/sbin/transactional-update\"\$#TRANSACTIONAL_UPDATE_SBIN=\"$work/root/usr/sbin/transactional-update\"#" \
    -e "s#^TRANSACTIONAL_UPDATE_BIN=\"/usr/bin/transactional-update\"\$#TRANSACTIONAL_UPDATE_BIN=\"$work/root/usr/bin/transactional-update\"#" \
    -e "s#^ABROOT_BIN=\"/usr/bin/abroot\"\$#ABROOT_BIN=\"$work/root/usr/bin/abroot\"#" \
    -e "s#^ABROOT_SBIN=\"/usr/sbin/abroot\"\$#ABROOT_SBIN=\"$work/root/usr/sbin/abroot\"#" \
    "$script" > "$work/install.sh"
for fixture_var in OS_RELEASE_ETC OS_RELEASE_USR OSTREE_BOOTED YUM_REPOS_DIR MOUNTINFO_PATH \
  STEAMOS_READONLY_BIN TRANSACTIONAL_UPDATE_SBIN TRANSACTIONAL_UPDATE_BIN ABROOT_BIN ABROOT_SBIN; do
  [ "$(grep -c "^${fixture_var}=\"$work/" "$work/install.sh")" = 1 ] \
    || { echo "test-install-script: ${fixture_var} fixture substitution failed" >&2; exit 1; }
done
# Harness-only boundary signals. pre_launch has no child; post_wait follows
# reaping and precedes ownership restoration. post_launch is present once the
# implementation has a direct asynchronous child and covers the launch/wait
# boundary before wait starts. fetch_delay signals only the captured installer
# PID while its download is active. Production has no signal-injection branch.
# Single-quoted sed templates produce literal shell expansions in the copy.
# shellcheck disable=SC2016
sed -e 's/^main() {$/main() {\n  printf "%s\\n" "$$" > "${TEST_DIR:?}\/installer-pid"/' \
    -e 's/^  pkg_rc=0$/  [ "${TEST_APT:-}" != pre_launch ] || kill -s "${TEST_SIGNAL:-TERM}" "$$"\n  pkg_rc=0/' \
    -e 's/^  \$SUDO "\$@" || pkg_rc=$?$/  $SUDO "$@" || pkg_rc=$?\n  [ "${TEST_APT:-}" != post_wait ] || kill -s "${TEST_SIGNAL:-TERM}" "$$"/' \
    -e 's/^  wait "\$!" || pkg_rc=$?$/  wait "$!" || pkg_rc=$?\n  [ "${TEST_APT:-}" != post_wait ] || kill -s "${TEST_SIGNAL:-TERM}" "$$"/' \
    -e 's/^  fetch_wait "\$fetch_done" "\$fetch_job_report" || fetch_rc=$?$/  fetch_wait "$fetch_done" "$fetch_job_report" || fetch_rc=$?\n  [ "${TEST_RELEASE:-}" != fetch_after_wait ] || kill -s "${TEST_SIGNAL:-TERM}" "$$"/' \
    -e 's/^  exec 9<&-$/  exec 9<\&-\n  [ "${TEST_APT:-}" != post_launch ] || kill -s "${TEST_SIGNAL:-TERM}" "$$"/' \
    "$work/install.sh" > "$work/install-boundaries.sh"
mv "$work/install-boundaries.sh" "$work/install.sh"
# Harness-only report failure: empty a job report by writing to /dev/full.
# shellcheck disable=SC2016
sed -e 's#^  job_capture "\$job_report" || return 0$#  job_capture "${TEST_REPORT_PATH:-$job_report}" || return 0#' \
  "$work/install.sh" > "$work/install-report-failure.sh"
mv "$work/install-report-failure.sh" "$work/install.sh"
[ "$(grep -c 'TEST_REPORT_PATH:-' "$work/install.sh")" = 1 ] \
  || { echo "test-install-script: job report substitution failed" >&2; exit 1; }
[ "$(grep -c 'TEST_APT:-.*pre_launch' "$work/install.sh")" = 1 ] \
  || { echo "test-install-script: pre-launch boundary substitution failed" >&2; exit 1; }
[ "$(grep -c 'TEST_APT:-.*post_wait' "$work/install.sh")" = 1 ] \
  || { echo "test-install-script: post-wait boundary substitution failed" >&2; exit 1; }
has_background_package=0
if grep -q '^  exec 9<&-$' "$script"; then
  has_background_package=1
  [ "$(grep -c 'TEST_APT:-.*post_launch' "$work/install.sh")" = 1 ] \
    || { echo "test-install-script: post-launch boundary substitution failed" >&2; exit 1; }
fi
has_async_fetch=1
[ "$(grep -c 'TEST_RELEASE:-.*fetch_after_wait' "$work/install.sh")" = 1 ] \
  || { echo "test-install-script: fetch post-wait substitution or wait form changed" >&2; exit 1; }
# Lifecycle probes use the production functions, never an installer run. The
# failed-query case owns a real active child; status cases use a completed
# publication record before their direct child's first reap.
# Harness-only shared-directory attacker: before the publication redirect,
# point its .part file at a known target. The production script has no such
# branch; its original redirect performs the actual vulnerable operation.
# shellcheck disable=SC2016
sed -e 's#^  printf .* > "$fetch_completion.part"$#  case "${TEST_ATTACK_PART:-}" in\n    outer) ln -s "$TEST_PROBE_DIR/protected-target" "${tmp}.fetch-complete.part" ;;\n    command) ln -s "$TEST_PROBE_DIR/protected-target" "${tmp}.command-complete.part" ;;\n  esac\n  &#' \
  "$script" > "$work/lifecycle-bindings.sh"
# Read each successful publication before the normal command cleanup. The
# expected legacy paths above are independent of the new private assignments.
# shellcheck disable=SC2016
sed -e 's#^  mv "\$fetch_completion.part" "\$fetch_completion"$#  &\n  case "${TEST_ATTACK_PART:-}" in\n    outer|command) cat "\$fetch_completion" > "\$probe_dir/\${TEST_ATTACK_PART}-record" ;;\n  esac#' \
  "$work/lifecycle-bindings.sh" > "$work/lifecycle-publication.sh"
mv "$work/lifecycle-publication.sh" "$work/lifecycle-bindings.sh"
sed 's/^fetch_wait() {$/fetch_wait_real() {/' \
  "$work/lifecycle-bindings.sh" > "$work/lifecycle-waits.sh"
mv "$work/lifecycle-waits.sh" "$work/lifecycle-bindings.sh"
sed '/^main "\$@"$/d' "$work/lifecycle-bindings.sh" > "$work/lifecycle-probes.sh"
# shellcheck disable=SC2016
[ "$(grep -cF 'ln -s "$TEST_PROBE_DIR/protected-target" "${tmp}.fetch-complete.part"' "$work/lifecycle-probes.sh")" = 1 ] \
  || { echo 'test-install-script: outer marker attack substitution failed' >&2; exit 1; }
# shellcheck disable=SC2016
[ "$(grep -cF 'ln -s "$TEST_PROBE_DIR/protected-target" "${tmp}.command-complete.part"' "$work/lifecycle-probes.sh")" = 1 ] \
  || { echo 'test-install-script: command marker attack substitution failed' >&2; exit 1; }
cat >> "$work/lifecycle-probes.sh" <<'EOF'
fetch_wait() {
  probe_dir="${TEST_PROBE_DIR:?}"
  printf '%s\n%s\n' "$1" "$2" > "$probe_dir/fetch-wait-args"
  fetch_wait_real "$@"
}
legacy_sentinels() {
  for suffix in .command-complete .command-complete.part .command-jobs \
    .command-child-jobs .fetch-complete .fetch-complete.part .fetch-jobs; do
    # The designated attack path is created at write time. All other legacy
    # paths are ordinary foreign files and must remain byte-identical.
    case "${TEST_ATTACK_PART:-}:$suffix" in
      outer:.fetch-complete.part|command:.command-complete.part) continue ;;
    esac
    printf 'outside\n' > "${1}${suffix}"
  done
}
probe_dir="${TEST_PROBE_DIR:?}"
case "$1" in
  query_failure)
    mkdir "$probe_dir/package"
    printf 'verified\n' > "$probe_dir/package/asset"
    (
      n=0
      while [ ! -e "$probe_dir/finish" ]; do
        n=$((n + 1))
        [ "$n" -lt 200 ] || exit 98
        sleep 0.05
      done
      : > "$probe_dir/child-finished"
    ) &
    jobs() { return 98; }
    pkg_dir="$probe_dir/package"
    download_dir=""
    job_report="$probe_dir/jobs"
    fetch_done=""
    fetch_keep=""
    trap on_exit EXIT
    exit 143
    ;;
  shared_tmp_markers)
    tmp="$(mktemp -d "$probe_dir/tmp.XXXXXX")"
    printf '%s\n' "$tmp" > "$probe_dir/tmp-path"
    legacy_sentinels "$tmp"
    printf 'protected-content\n' > "$probe_dir/protected-target"
    auto_tmp=0
    fetch_keep=""
    fetch_command_done=""
    fetch_command_report=""
    trap fetch_cleanup EXIT
    exit 0
    ;;
  command_markers)
    tmp="$(mktemp -d "$probe_dir/tmp.XXXXXX")"
    printf '%s\n' "$tmp" > "$probe_dir/tmp-path"
    legacy_sentinels "$tmp"
    printf 'protected-content\n' > "$probe_dir/protected-target"
    auto_tmp=0
    fetch_keep=""
    fetch_run sleep 0
    ;;
  parent_failure)
    tmp="$(mktemp -d "$probe_dir/tmp.XXXXXX")"
    printf '%s\n' "$tmp" > "$probe_dir/tmp-path"
    legacy_sentinels "$tmp"
    auto_tmp=0
    fetch_keep="${2##* }"
    trap fetch_cleanup EXIT
    exit "${2%% *}"
    ;;
  package_report)
    pkg_dir="$probe_dir/package"
    mkdir "$pkg_dir"
    printf 'verified\n' > "$pkg_dir/asset"
    cat > "$probe_dir/package-child.sh" <<'CHILD'
printf 'spawned-parent=%s arg=%s\n' "$PPID" "$1" > "$TEST_PROBE_DIR/package-child-progress"
kill -s TERM "$PPID"
n=0
while kill -0 "$PPID" 2>/dev/null && [ "$n" -lt 100 ]; do
  n=$((n + 1))
  sleep 0.1
done
printf 'asset=%s\n' "$(cat "$1" 2>/dev/null)" >> "$TEST_PROBE_DIR/package-child-progress"
[ "$(cat "$1")" != verified ] || : > "$TEST_PROBE_DIR/child-read"
CHILD
    jobs() {
      printf '%s\n' "$job_path" > "$probe_dir/job-capture-path"
      : > "$probe_dir/in-on-exit"
      return 98
    }
    download_dir="$pkg_dir"
    fetch_done=""
    fetch_keep=""
    SUDO=""
    trap on_exit EXIT
    trap 'exit 143' TERM
    install_verified sh "$probe_dir/package-child.sh" "$pkg_dir/asset"
    ;;
  main_cleanup)
    tmp="$(mktemp -d "$probe_dir/tmp.XXXXXX")"
    printf '%s\n' "$tmp" > "$probe_dir/tmp-path"
    legacy_sentinels "$tmp"
    download_dir="$tmp"
    fetch_done="${download_dir}/.fetch-complete"
    fetch_job_report="${download_dir}/.fetch-jobs"
    printf '143 -\n' > "$fetch_done"
    pkg_dir=""
    job_report=""
    trap on_exit EXIT
    exit 143
    ;;
  fetch_private_paths)
    # Observe directory creation in this probe, as a shared-directory client
    # can, and place foreign fixtures before fetch_release starts its worker.
    mktemp() {
      observed_tmp="$(command mktemp "$@")"
      printf '%s\n' "$observed_tmp" > "$probe_dir/tmp-path"
      legacy_sentinels "$observed_tmp"
      printf '%s\n' "$observed_tmp"
    }
    fetch_verified() {
      sleep 0.1
      tmp="$2"
      auto_tmp=0
      fetch_keep=""
      trap fetch_cleanup EXIT
      printf 'verified\n' > "$tmp/asset.deb"
      printf '%s/asset.deb\n' "$tmp"
    }
    fetch_release _amd64.deb
    printf '%s\n' "$download_dir" > "$probe_dir/tmp-path"
    ;;
  standalone_creation_failure)
    # Observe any publication without allowing an out-of-scope path write. A
    # missing guard calls this spy with tmp empty and a root-level path.
    fetch_publish() {
      printf 'tmp=%s completion=%s\n' "$tmp" "$fetch_completion" \
        > "$probe_dir/publication-attempt"
      exit "$1"
    }
    fetch_verified _amd64.deb
    ;;
  partial_removed_before_publish)
    tmp="$(mktemp -d "$probe_dir/tmp.XXXXXX")"
    printf '%s\n' "$tmp" > "$probe_dir/tmp-path"
    fetch_partial="$tmp/irlume_0.99.0_amd64.deb"
    printf 'partial-download-bytes\n' > "$fetch_partial"
    fetch_completion="$tmp/.command-complete"
    auto_tmp=0
    fetch_keep="${2:-}"
    mv() {
      if [ -e "$fetch_partial" ]; then
        printf 'present\n' > "$probe_dir/partial-at-publish"
      else
        printf 'removed\n' > "$probe_dir/partial-at-publish"
      fi
      command mv "$@"
    }
    fetch_publish "${3:-23}"
    ;;
  malformed_rc_record)
    printf 'abc -\n' > "$probe_dir/completion"
    ( exit 0 ) &
    probe_rc=0
    fetch_wait "$probe_dir/completion" "$probe_dir/jobs" || probe_rc=$?
    [ "$probe_rc" = 1 ] && [ "$fetch_keep" = keep ] || {
      printf 'malformed record returned %s with %s, want 1 with keep\n' \
        "$probe_rc" "${fetch_keep:-unset}" >&2
      exit 1
    }
    ;;
  keep_status)
    printf '%s keep\n' "$2" > "$probe_dir/completion"
    ( exit "$2" ) &
    probe_rc=0
    fetch_wait "$probe_dir/completion" "$probe_dir/jobs" || probe_rc=$?
    [ "$probe_rc" = "$3" ] && [ "$fetch_keep" = keep ] || {
      printf 'published %s keep returned %s with %s, want %s with keep\n' \
        "$2" "$probe_rc" "${fetch_keep:-unset}" "$3" >&2
      exit 1
    }
    ;;
  fetch_run_enospc)
    tmp="$(mktemp -d "$probe_dir/tmp.XXXXXX")"
    fetch_partial="$tmp/irlume_0.99.0_amd64.deb"
    auto_tmp=0
    fetch_keep=""
    # Simulate a full TMPDIR where any write fails while fetch_partial exists.
    job_capture() {
      if [ -e "$fetch_partial" ]; then
        printf 'job_capture_called_while_full\n' > "$probe_dir/job-capture-fail"
        return 1
      fi
      command true
    }
    mv() {
      if [ -e "$fetch_partial" ]; then
        printf 'present\n' > "$probe_dir/partial-at-publish"
      else
        printf 'removed\n' > "$probe_dir/partial-at-publish"
      fi
      command mv "$@"
    }
    probe_rc=0
    fetch_run sh -c 'printf partial-bytes > "$1"; exit 23' sh "$fetch_partial" || probe_rc=$?
    [ "$probe_rc" = 23 ] && [ "$fetch_keep" = - ] && [ ! -e "$fetch_partial" ] \
      && [ ! -e "$probe_dir/job-capture-fail" ] \
      && [ "$(cat "$probe_dir/partial-at-publish" 2>/dev/null)" = removed ] || {
      printf 'fetch_run_enospc failed: rc=%s keep=%s partial=%s jc=%s at_pub=%s\n' \
        "$probe_rc" "${fetch_keep:-unset}" "$([ -e "$fetch_partial" ] && echo present || echo gone)" \
        "$(cat "$probe_dir/job-capture-fail" 2>/dev/null || echo ok)" \
        "$(cat "$probe_dir/partial-at-publish" 2>/dev/null || echo missing)" >&2
      exit 1
    }
    rm -rf "$tmp"
    ;;
esac
EOF
sed 's/^main "\$@"$/fetch_verified "$@"/' "$work/install.sh" > "$work/fetch-verified.sh"
[ "$(grep -cxF 'fetch_verified "$@"' "$work/fetch-verified.sh")" = 1 ] \
  || { echo 'test-install-script: install.sh no longer has one main "$@" line' >&2; exit 1; }
key_fp="$(sed -n 's/^KEY_FP="\([0-9A-F]\{40\}\)"$/\1/p' "$script")"
[ -n "$key_fp" ] \
  || { echo "test-install-script: install.sh no longer pins KEY_FP" >&2; exit 1; }
env --default-signal=HUP,INT,TERM true \
  || { echo "test-install-script: env --default-signal is missing (GNU coreutils 8.31 or newer)" >&2; exit 1; }

mkdir "$work/bin" "$work/opt"
for tool in sh mktemp rm mv grep gzip sed awk basename dirname cat mkdir chmod sha256sum env sleep ln tr wc stat; do
  ln -s "$(command -v "$tool")" "$work/bin/$tool"
done
REAL_INSTALL="$(command -v install)"
cat > "$work/bin/uname" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-m" ]; then
  printf '%s\n' "${TEST_UNAME_M:-x86_64}"
  exit 0
fi
exit 99
EOF
chmod +x "$work/bin/uname"

printf 'Package: irlume\n' | gzip > "$work/lists.gz"
printf 'Package: other\n' | gzip > "$work/empty.gz"
printf 'not gzip\n' > "$work/garbage"

# A release: one asset per GitHub release lane (.deb and Arch .pkg.tar.zst;
# Fedora ships through Copr) and the SHA256SUMS that lists them.
mkdir "$work/release"
for asset in irlume_0.99.0_amd64.deb irlume-0.99.0-1-x86_64.pkg.tar.zst; do
  printf 'stand-in %s\n' "$asset" > "$work/release/$asset"
done
(cd "$work/release" && sha256sum irlume_* irlume-*) > "$work/SHA256SUMS"
# A release whose only asset, irlume__amd64.deb, names no version: the .deb
# pattern selects it, and the version read from its name is empty. Made after
# the SHA256SUMS above, which does not list it.
printf 'stand-in irlume__amd64.deb\n' > "$work/release/irlume__amd64.deb"
(cd "$work/release" && sha256sum irlume__amd64.deb) > "$work/SHA256SUMS.no_version"

cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
# Stand-in curl: log the URL; answer the PPA index by TEST_PPA, and the
# release by TEST_RELEASE: none refuses SHA256SUMS, which ends the run at the
# release lane with no download; no_sig serves SHA256SUMS and refuses its
# signature; bad_sum serves an asset that does not match SHA256SUMS;
# no_version serves the release whose .deb names no version; listed serves
# the SHA256SUMS a case wrote to $TEST_DIR/SHA256SUMS.listed; cut
# breaks the asset off after a few bytes, as curl exits 18 on a partial
# transfer; fetch_delay sends TEST_SIGNAL only to the captured installer PID
# and keeps a completed asset's download process alive for ten seconds;
# interrupt_HUP, interrupt_INT and interrupt_TERM write a few bytes
# of the asset, then send that signal to the shell running the download and
# die of it, as a closed terminal, a Ctrl-C or a kill ends a real download
# (it logs that it outlived the signal if it does not die); every other mode
# serves all three. It writes only inside the test directory.
out=""
url=""
write_out=""
curl_args="$*"
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -w) write_out="$2"; shift ;;
    http*) url="$1" ;;
  esac
  shift
done
printf 'curl %s\n' "$url" >> "$TEST_LOG"
[ "${TEST_LOG_CURL_ARGS:-0}" != "1" ] || printf 'curl-args %s\n' "$curl_args" >> "$TEST_LOG"
case "$out" in
  "$TEST_DIR"/*) ;;
  *) printf 'curl refused -o %s\n' "$out" >> "$TEST_LOG"; exit 23 ;;
esac
case "$url" in
  *Packages.gz)
    code=200
    status=0
    case "$TEST_PPA" in
      absent) code=404; status=22 ;;
      server_error) code=500; status=22 ;;
      unavailable) code=503; status=22 ;;
      rate_limited) code=429; status=22 ;;
      no_code) code=""; status=22 ;;
      offline) code=000; status=6 ;;
    esac
    if [ -n "$write_out" ]; then
      [ "$write_out" = '%{http_code}' ] || exit 99
      printf '%s' "$code"
    fi
    [ "$status" = 0 ] || exit "$status"
    case "$TEST_PPA" in
      lists) cat "$TEST_DIR/lists.gz" > "$out" ;;
      empty) cat "$TEST_DIR/empty.gz" > "$out" ;;
      garbage) cat "$TEST_DIR/garbage" > "$out" ;;
    esac
    ;;
  */releases/latest/download/SHA256SUMS)
    [ "$TEST_RELEASE" != none ] || exit 22
    if [ "$TEST_RELEASE" = no_version ]; then
      cat "$TEST_DIR/SHA256SUMS.no_version" > "$out"
    elif [ "$TEST_RELEASE" = listed ]; then
      cat "$TEST_DIR/SHA256SUMS.listed" > "$out"
    else
      cat "$TEST_DIR/SHA256SUMS" > "$out"
    fi
    ;;
  */releases/latest/download/SHA256SUMS.asc)
    [ "$TEST_RELEASE" != no_sig ] || exit 22
    printf 'stand-in signature\n' > "$out"
    ;;
  */releases/latest/download/irlume*)
    asset="$TEST_DIR/release/${url##*/}"
    [ -f "$asset" ] || exit 22
    case "$TEST_RELEASE" in
      bad_sum) printf 'changed\n' > "$out" ;;
      cut) printf 'stand-in' > "$out"; exit 18 ;;
      fetch_delay)
        cat "$asset" > "$out"
        kill -s "${TEST_SIGNAL:-TERM}" "$(cat "$TEST_DIR/installer-pid")"
        exec sleep 10
        ;;
      interrupt_*)
        sig="${TEST_RELEASE#interrupt_}"
        printf 'stand-in' > "$out"
        kill -s "$sig" "$PPID"
        kill -s "$sig" "$$"
        printf 'curl outlived SIG%s\n' "$sig" >> "$TEST_LOG"
        exit 99
        ;;
      *) cat "$asset" > "$out" ;;
    esac
    ;;
  */coprs/archledger/irlume/repo/fedora-*/archledger-irlume-fedora-*.repo)
    case "${TEST_COPR_REPO:-valid}" in
      valid)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
name=Copr repo for irlume owned by archledger
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
type=rpm-md
skip_if_unavailable=True
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
repo_gpgcheck=0
enabled=1
enabled_metadata=1
REPO
        ;;
      outage) exit 22 ;;
      no_gpgcheck)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
name=Copr repo for irlume owned by archledger
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
type=rpm-md
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
enabled=1
REPO
        ;;
      gpgcheck_zero)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=0
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      http_baseurl)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=http://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      http_gpgkey)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=1
gpgkey=http://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      foreign_host)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://evil.example/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      foreign_section)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
[evil]
baseurl=https://evil.example/rpm/
gpgcheck=0
REPO
        ;;
      wrong_section)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:attacker:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      mirrorlist)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
mirrorlist=https://evil.example/mirrors
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      sslverify_off)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=1
sslverify=0
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      dup_gpgcheck)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=1
gpgcheck=0
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      path_traversal)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/../../evil/
gpgcheck=1
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
REPO
        ;;
      nul_byte)
        printf '[copr:copr.fedorainfracloud.org:archledger:irlume]\nbaseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/\ngpgcheck=1\ngpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg\n\000' > "$out"
        ;;
      cont_gpgkey)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
 name=1 https://evil.example/attacker.gpg
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
gpgcheck=1
REPO
        ;;
      cont_baseurl)
        cat > "$out" <<'REPO'
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
	name=1 https://evil.example/repo/
gpgkey=https://download.copr.fedorainfracloud.org/results/archledger/irlume/pubkey.gpg
gpgcheck=1
REPO
        ;;
      *) exit 99 ;;
    esac
    ;;
  *) exit 22 ;;
esac
EOF
# Stand-in gpg: the key always imports except under no_import, and only good,
# bad_sum, no_version, listed, cut and the interrupt modes (whose signature
# is fine) report both GOODSIG and the pinned key's VALIDSIG with exit 0.
cat > "$work/bin/gpg" <<'EOF'
#!/bin/sh
printf 'gpg %s\n' "$*" >> "$TEST_LOG"
case " $* " in
  *" --list-keys "*)
    [ "${TEST_GPG_HAS_KEY:-0}" = "1" ]
    ;;
  *" --import "*)
    cat > /dev/null
    [ "$TEST_RELEASE" != no_import ]
    ;;
  *" --verify "*)
    case "$TEST_RELEASE" in
      good|bad_sum|no_version|listed|cut|interrupt_*|fetch_delay|fetch_after_wait)
        printf '[GNUPG:] GOODSIG C10B8492BD7F30C6 archledger <archledger236@gmail.com>\n'
        printf '[GNUPG:] VALIDSIG %s 2026-01-01 1767225600 0 4 0 22 8 00 %s\n' "$TEST_KEY_FP" "$TEST_KEY_FP"
        ;;
      expsig)
        printf '[GNUPG:] EXPSIG C10B8492BD7F30C6 archledger <archledger236@gmail.com>\n'
        printf '[GNUPG:] VALIDSIG %s 2026-01-01 1767225600 0 4 0 22 8 00 %s\n' "$TEST_KEY_FP" "$TEST_KEY_FP"
        exit 1
        ;;
      validsig_nonzero)
        printf '[GNUPG:] GOODSIG C10B8492BD7F30C6 archledger <archledger236@gmail.com>\n'
        printf '[GNUPG:] VALIDSIG %s 2026-01-01 1767225600 0 4 0 22 8 00 %s\n' "$TEST_KEY_FP" "$TEST_KEY_FP"
        exit 1
        ;;
      no_goodsig)
        printf '[GNUPG:] EXPSIG C10B8492BD7F30C6 archledger <archledger236@gmail.com>\n'
        printf '[GNUPG:] VALIDSIG %s 2026-01-01 1767225600 0 4 0 22 8 00 %s\n' "$TEST_KEY_FP" "$TEST_KEY_FP"
        ;;
      unanchored_validsig)
        printf '[GNUPG:] GOODSIG C10B8492BD7F30C6 archledger <archledger236@gmail.com>\n'
        printf 'not-gnupg VALIDSIG %s 2026-01-01\n' "$TEST_KEY_FP"
        ;;
      *) exit 1 ;;
    esac
    ;;
  *) exit 99 ;;
esac
EOF
cat > "$work/bin/gpgconf" <<'EOF'
#!/bin/sh
[ "${TEST_LOG_GPGCONF:-0}" != "1" ] || printf 'gpgconf %s GNUPGHOME=%s\n' "$*" "${GNUPGHOME:-}" >> "$TEST_LOG"
exit 0
EOF
cat > "$work/bin/add-apt-repository" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >> "$TEST_LOG"
if [ "${TEST_ADD_APT_REPO:-ok}" = "fail" ]; then
  printf 'E: add-apt-repository visible error\n' >&2
  exit 1
fi
EOF
# Stand-in apt-get: under TEST_APT=fail an install exits 100, as apt-get does
# when an install fails. Under TEST_APT=signal_shell an install first sends
# SIGTERM to the shell that started it, the run of the copy, and to nothing
# else. It and post_launch both wait up to 10 seconds for that shell to end;
# child_int sends SIGINT to itself, proving the asynchronous child did not
# inherit an ignored interrupt. Each applicable mode touches apt-done when
# finished. An install records the local .deb path in deb-path and logs
# "apt-get read the verified <name>" only when it holds the verified asset.
cat > "$work/bin/apt-get" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >> "$TEST_LOG"
if [ "${1:-}" = install ]; then
  if [ "$TEST_APT" = signal_shell ] || [ "$TEST_APT" = report_io_failure ]; then
    kill -s TERM "$PPID"
  fi
  if [ "$TEST_APT" = child_int ]; then
    kill -s INT "$$"
    printf 'apt-get: SIGINT was ignored\n' >> "$TEST_LOG"
  fi
  if [ "$TEST_APT" = stdin_pkg ]; then
    IFS= read -r answer || exit 98
    printf 'apt-get stdin: %s\n' "$answer" >> "$TEST_LOG"
    [ "$answer" = 'keep-local-conffile' ] || exit 97
  fi
  case "$TEST_APT" in signal_shell|report_io_failure|post_launch)
    n=0
    while kill -0 "$PPID" 2>/dev/null; do
      n=$((n + 1))
      if [ "$n" -gt 100 ]; then
        printf 'apt-get: the shell outlived SIGTERM\n' >> "$TEST_LOG"
        break
      fi
      sleep 0.1
    done
    ;;
  esac
  for arg in "$@"; do
    case "$arg" in
      /*.deb)
        printf '%s\n' "$arg" > "$TEST_DIR/deb-path"
        release="$TEST_DIR/release/${arg##*/}"
        if [ -f "$arg" ] && [ -f "$release" ] && [ "$(cat "$arg")" = "$(cat "$release")" ]; then
          printf 'apt-get read the verified %s\n' "${arg##*/}" >> "$TEST_LOG"
        fi
        ;;
    esac
  done
  case "$TEST_APT" in signal_shell|report_io_failure|post_launch|child_int) : > "$TEST_DIR/apt-done" ;; esac
  case "${TEST_DEB_STATE:-missing}" in
    hold_same|hold_older)
      printf 'E: Held packages were changed and -y was used without --allow-change-held-packages.\n' >&2
      exit 100
      ;;
  esac
  [ "$TEST_APT" != fail ] || exit 100
fi
EOF
# Stand-in package commands: Fedora's dnf (Copr only; TEST_DNF=fail by default,
# ok lets Copr succeed with realistic upgrade/reinstall NEVR rules and DNF4/5
# repoquery --available --queryformat validation) and Arch's AUR helpers.
cat > "$work/bin/dnf" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >> "$TEST_LOG"
subcmd=""
saw_available=0
saw_queryformat=0
saw_short_qf=0
for arg in "$@"; do
  case "$arg" in
    --available) saw_available=1 ;;
    --queryformat|--queryformat=*) saw_queryformat=1 ;;
    --qf|--qf=*) saw_short_qf=1 ;;
    -*) ;;
    *)
      [ -n "$subcmd" ] || subcmd="$arg"
      ;;
  esac
done
evr_file="$TEST_DIR/rpm-installed-evr"
cand_evr="0:0.99.0-1.fc44"
have_evr=""
[ -f "$evr_file" ] && have_evr="$(cat "$evr_file")"
case "${TEST_DNF:-fail}" in
  ok)
    case "$subcmd" in
      copr) exit 0 ;;
      install)
        printf '%s\n' "$cand_evr" > "$evr_file"
        exit 0
        ;;
      upgrade)
        if [ "$have_evr" = "0:0.98.0-1.fc44" ]; then
          printf '%s\n' "$cand_evr" > "$evr_file"
        fi
        exit 0
        ;;
      reinstall)
        # Real DNF4/DNF5 requires exact NEVR match for reinstall.
        if [ "$have_evr" = "$cand_evr" ]; then
          exit 0
        fi
        printf 'Installed package irlume (%s) not available for reinstall (repo has %s).\n' \
          "${have_evr:-none}" "$cand_evr" >&2
        exit 1
        ;;
      repoquery)
        # DNF5 registers --queryformat (not --qf) on repoquery.
        if [ "$saw_short_qf" -eq 1 ] || [ "$saw_available" -ne 1 ] || [ "$saw_queryformat" -ne 1 ]; then
          printf 'Unknown or missing argument on dnf repoquery\n' >&2
          exit 2
        fi
        printf '%s\n' "$cand_evr"
        exit 0
        ;;
      *) exit 99 ;;
    esac
    ;;
  copr_fail)
    exit 1
    ;;
  fail) exit 1 ;;
  *) exit 99 ;;
esac
EOF
cat > "$work/bin/yay" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >> "$TEST_LOG"
[ "${TEST_YAY:-fail}" = "ok" ]
EOF
cat > "$work/opt/paru" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >> "$TEST_LOG"
[ "${TEST_PARU:-ok}" = "ok" ]
EOF
chmod +x "$work/opt/paru"
cat > "$work/bin/rpm" <<'EOF'
#!/bin/sh
printf 'rpm %s\n' "$*" >> "$TEST_LOG"
evr_file="$TEST_DIR/rpm-installed-evr"
case "${1:-}" in
  -q)
    shift
    qf=""
    if [ "${1:-}" = "--qf" ]; then
      qf="$2"
      shift 2
    fi
    [ "${1:-}" = "irlume" ] || exit 98
    [ "${TEST_RPM_STATE:-missing}" != "query_error" ] || exit 2
    if [ -f "$evr_file" ]; then
      evr="$(cat "$evr_file")"
      if [ -n "$qf" ]; then
        printf '%s\n' "$evr"
      else
        printf 'irlume-%s.x86_64\n' "${evr#*:}"
      fi
      exit 0
    fi
    printf 'package irlume is not installed\n'
    exit 1
    ;;
  -qp)
    shift
    [ "${1:-}" = "--nosignature" ] && shift
    [ "${1:-}" = "--qf" ] && shift 2
    pkg_path="${1:-}"
    [ -f "$pkg_path" ] || exit 2
    vr="$(basename "$pkg_path" | sed -n 's/^irlume-\(.*\)\.x86_64\.rpm$/\1/p')"
    [ -n "$vr" ] || exit 2
    printf '0:%s\n' "$vr"
    exit 0
    ;;
  --eval)
    expr="${2:-}"
    awk -v expr="$expr" '
    function segcmp(a, b,    na, nb, n, i, av, bv, x, y) {
      na = split(a, av, ".")
      nb = split(b, bv, ".")
      n = na > nb ? na : nb
      for (i = 1; i <= n; i++) {
        x = (i <= na) ? av[i] : ""
        y = (i <= nb) ? bv[i] : ""
        if (x ~ /^[0-9]+$/ && y ~ /^[0-9]+$/) {
          if (x + 0 < y + 0) return -1
          if (x + 0 > y + 0) return 1
        } else {
          if (x < y) return -1
          if (x > y) return 1
        }
      }
      return 0
    }
    BEGIN {
      n = 0
      rest = expr
      while (match(rest, /rpm\.vercmp\('\''[^'\'']*'\'', '\''[^'\'']*'\''\)/)) {
        call = substr(rest, RSTART, RLENGTH)
        sub(/^rpm\.vercmp\('\''/, "", call)
        sub(/'\''\)$/, "", call)
        split(call, pair, /'\'', '\''/)
        n++
        a[n] = pair[1]
        b[n] = pair[2]
        rest = substr(rest, RSTART + RLENGTH)
      }
      if (n != 2) exit 97
      c = segcmp(a[1], b[1])
      if (c == 0) c = segcmp(a[2], b[2])
      print c
    }'
    exit $?
    ;;
  *) exit 98 ;;
esac
EOF
# Stand-in systemctl: is-active answers by TEST_DAEMON, as systemctl does:
# the state on stdout, and a non-zero status for any state but active. On a
# system not booted with systemd (no_systemd) it prints no state, only an
# error on stderr, and exits 1. Under remake, which is otherwise active,
# enable makes a directory, with the file not-this-run in it, at the path of
# the directory apt-get installed the .deb from, which the script removed
# after the install (it logs when that directory is still there).
cat > "$work/bin/systemctl" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >> "$TEST_LOG"
if [ "${1:-}" = enable ] && [ "$TEST_DAEMON" = remake ]; then
  dir="$(dirname "$(cat "$TEST_DIR/deb-path")")"
  if [ -e "$dir" ]; then
    printf 'systemctl: the download directory is still there\n' >> "$TEST_LOG"
  else
    mkdir "$dir" && : > "$dir/not-this-run"
  fi
fi
if [ "${1:-}" = is-active ]; then
  case "$TEST_DAEMON" in
    active|remake) echo active ;;
    failed) echo failed; exit 3 ;;
    no_systemd)
      echo "System has not been booted with systemd as init system (PID 1). Can't operate." >&2
      exit 1 ;;
    *) exit 99 ;;
  esac
fi
EOF
# A user who is not root, whoever runs the test: as root, Arch would stop
# before its AUR helper.
cat > "$work/bin/id" <<'EOF'
#!/bin/sh
[ "$*" = -u ] || exit 99
printf '%s\n' "${TEST_UID:-1000}"
EOF
cat > "$work/bin/dpkg-query" <<'EOF'
#!/bin/sh
printf 'dpkg-query %s\n' "$*" >> "$TEST_LOG"
case "${TEST_APT:-}" in
  early_HUP|early_INT|early_TERM)
    sig=${TEST_APT#early_}
    # Walk upward from $PPID to the outermost ancestor running $TEST_DIR/install.sh:
    # dash execs a single simple command inside $(...) directly (so $PPID is install.sh),
    # whereas bash forks a command-substitution subshell carrying the same cmdline.
    pid="$PPID"
    target=""
    while [ -n "$pid" ] && [ "$pid" -gt 1 ] 2>/dev/null && [ -r "/proc/$pid/cmdline" ]; do
      if grep -aqF -- "$TEST_DIR/install.sh" "/proc/$pid/cmdline" 2>/dev/null; then
        target="$pid"
      elif [ -n "$target" ]; then
        break
      fi
      pid="$(awk -F ')' '{ split($NF, a, " "); print a[2] }' "/proc/$pid/stat" 2>/dev/null || true)"
    done
    [ -n "$target" ] || exit 94
    kill -s "$sig" "$target"
    sleep 1
    ;;
esac
fmt=""
while [ $# -gt 0 ]; do
  case "$1" in
    -f) fmt="$2"; shift ;;
  esac
  shift
done
case "${TEST_DEB_STATE:-missing}" in
  missing) exit 1 ;;
  query_error) exit 2 ;;
  residual_same)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'deinstall ok config-files\t0.99.0\n' ;;
      '${Status}') printf 'deinstall ok config-files' ;;
      *) exit 98 ;;
    esac
    ;;
  half_configured)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'install ok half-configured\t0.99.0\n' ;;
      '${Status}') printf 'install ok half-configured' ;;
      *) exit 98 ;;
    esac
    ;;
  half_configured_newer)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'install ok half-configured\t1.0.0\n' ;;
      '${Status}') printf 'install ok half-configured' ;;
      *) exit 98 ;;
    esac
    ;;
  hold_half_configured)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'hold ok half-configured\t1.0.0\n' ;;
      '${Status}') printf 'hold ok half-configured' ;;
      *) exit 98 ;;
    esac
    ;;
  triggers_pending_newer)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'install ok triggers-pending\t1.0.0\n' ;;
      '${Status}') printf 'install ok triggers-pending' ;;
      *) exit 98 ;;
    esac
    ;;
  half_installed)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'install reinstreq half-installed\t0.99.0\n' ;;
      '${Status}') printf 'install reinstreq half-installed' ;;
      *) exit 98 ;;
    esac
    ;;
  unpacked)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'install ok unpacked\t0.99.0\n' ;;
      '${Status}') printf 'install ok unpacked' ;;
      *) exit 98 ;;
    esac
    ;;
  installed_same)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'install ok installed\t0.99.0\n' ;;
      '${Status}') printf 'install ok installed' ;;
      *) exit 98 ;;
    esac
    ;;
  installed_older)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'install ok installed\t0.98.0\n' ;;
      '${Status}') printf 'install ok installed' ;;
      *) exit 98 ;;
    esac
    ;;
  installed_newer)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'install ok installed\t1.0.0\n' ;;
      '${Status}') printf 'install ok installed' ;;
      *) exit 98 ;;
    esac
    ;;
  hold_same)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'hold ok installed\t0.99.0\n' ;;
      '${Status}') printf 'hold ok installed' ;;
      *) exit 98 ;;
    esac
    ;;
  hold_older)
    case "$fmt" in
      '${Status}\t${Version}\n') printf 'hold ok installed\t0.98.0\n' ;;
      '${Status}') printf 'hold ok installed' ;;
      *) exit 98 ;;
    esac
    ;;
  *) exit 99 ;;
esac
EOF
cat > "$work/bin/dpkg" <<'EOF'
#!/bin/sh
printf 'dpkg %s\n' "$*" >> "$TEST_LOG"
[ "${1:-}" = "--compare-versions" ] && { [ "${3:-}" = "le" ] || [ "${3:-}" = "lt" ]; } || exit 99
awk -v a="$2" -v op="$3" -v b="$4" '
BEGIN {
  na = split(a, av, ".")
  nb = split(b, bv, ".")
  n = na > nb ? na : nb
  for (i = 1; i <= n; i++) {
    x = (i <= na) ? av[i] + 0 : 0
    y = (i <= nb) ? bv[i] + 0 : 0
    if (x < y) exit 0
    if (x > y) exit 1
  }
  exit (op == "le" ? 0 : 1)
}'
EOF
cat > "$work/bin/pacman" <<'EOF'
#!/bin/sh
printf 'pacman %s\n' "$*" >> "$TEST_LOG"
case "${1:-}" in
  -Q)
    [ "${2:-}" = "irlume" ] || exit 98
    # Locale-independent queries must force LC_ALL=C so the missing-package
    # message is never translated.
    [ "${LC_ALL:-}" = "C" ] || { printf 'pacman -Q called without LC_ALL=C (got %s)\n' "${LC_ALL:-unset}" >> "$TEST_LOG"; exit 97; }
    case "${TEST_ARCH_STATE:-missing}" in
      missing)
        printf "error: package 'irlume' was not found\n" >&2
        exit 1
        ;;
      missing_with_warning)
        if [ -e ./irlume ]; then
          printf "pacman -Q ran in caller CWD containing ./irlume\n" >> "$TEST_LOG"
          exit 95
        fi
        printf "warning: config file /etc/pacman.conf, line 42: directive 'TotalDownload' in section 'options' not recognized.\n" >&2
        printf "error: package 'irlume' was not found\n" >&2
        exit 1
        ;;
      warning_only_error)
        printf "warning: config file /etc/pacman.conf, line 42: directive 'TotalDownload' in section 'options' not recognized.\n" >&2
        exit 1
        ;;
      installed_same)
        printf 'irlume 0.99.0-1\n'
        ;;
      installed_older)
        printf 'irlume 0.98.0-1\n'
        ;;
      installed_newer)
        printf 'irlume 1.0.0-1\n'
        ;;
      installed_git_newer)
        printf 'irlume-git 0.99.0.r1.gabcdef-1\n'
        ;;
      installed_git_older)
        printf 'irlume-git 0.98.0.r1.gabcdef-1\n'
        ;;
      query_error)
        printf 'error: failed to initialize alpm library\n' >&2
        exit 1
        ;;
      malformed_output)
        printf 'irlume\n'
        ;;
      *) exit 99 ;;
    esac
    ;;
  -U)
    for arg in "$@"; do
      case "$arg" in
        /*.pkg.tar.zst)
          release="$TEST_DIR/release/${arg##*/}"
          if [ -f "$arg" ] && [ -f "$release" ] && [ "$(cat "$arg")" = "$(cat "$release")" ]; then
            printf 'pacman read the verified %s\n' "${arg##*/}" >> "$TEST_LOG"
          fi
          ;;
      esac
    done
    ;;
  *)
    # Reject -Qi or unexpected flags so regressions back to localized -Qi fail.
    exit 96
    ;;
esac
EOF
cat > "$work/bin/vercmp" <<'EOF'
#!/bin/sh
printf 'vercmp %s\n' "$*" >> "$TEST_LOG"
case "$1:$2" in
  0.99.0-1:0.99.0-1) echo 0 ;;
  0.99.0-1:0.98.0-1) echo 1 ;;
  0.99.0-1:1.0.0-1) echo -1 ;;
  0.99.0-1:0.99.0.r1.gabcdef-1) echo -1 ;;
  *) exit 99 ;;
esac
EOF
cat > "$work/bin/sudo" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "true" ]; then
  printf 'sudo -n true\n' >> "$TEST_LOG"
  [ "${TEST_SUDO_NOPASSWD:-0}" = "1" ]
  exit $?
fi
if [ "${1:-}" = "-v" ]; then
  printf 'sudo -v\n' >> "$TEST_LOG"
  [ "${TEST_SUDO_FAIL:-0}" != "1" ] || exit 1
  exit 0
fi
[ "${1:-}" = "-n" ] && shift
exec "$@"
EOF
# Stand-in install: logs exact invocation (verifying -m 0644 -o root -g root),
# strips -o/-g so unprivileged tests succeed, and delegates to real install so
# real 0644 file permissions and contents are written.
cat > "$work/bin/install" <<EOF
#!/bin/sh
printf 'install %s\n' "\$*" >> "\$TEST_LOG"
set -- "\$@"
mode=""
src=""
dst=""
while [ \$# -gt 0 ]; do
  case "\$1" in
    -m) mode="\$2"; shift ;;
    -o|-g) shift ;;
    -*) ;;
    *)
      if [ -z "\$src" ]; then src="\$1"; else dst="\$1"; fi
      ;;
  esac
  shift
done
if [ -n "\$mode" ]; then
  exec "$REAL_INSTALL" -m "\$mode" "\$src" "\$dst"
fi
exec "$REAL_INSTALL" "\$src" "\$dst"
EOF
cat > "$work/bin/rpm-ostree" <<'EOF'
#!/bin/sh
printf 'rpm-ostree %s\n' "$*" >> "$TEST_LOG"
case "${1:-}" in
  status)
    [ "${2:-}" = "--json" ] || exit 98
    case "${TEST_OSTREE_JSON:-fresh}" in
      fresh)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": true,
      "osname": "fedora",
      "requested-packages": [],
      "requested-local-packages": []
    }
  ]
}
JSON
        ;;
      layered)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": false,
      "staged": true,
      "requested-packages": []
    },
    {
      "booted": true,
      "osname": "fedora",
      "base-commit-meta": {
        "booted": false,
        "nested": { "requested-packages": ["other"] }
      },
      "requested-packages": ["vim", "irlume"],
      "requested-local-packages": []
    }
  ]
}
JSON
        ;;
      layered_local)
        printf '{"deployments":[{"booted":true,"packages":[],"requested-packages":[],"requested-local-packages":["irlume-0.98.0-1.fc44.x86_64"]}]}\n'
        ;;
      layered_fileoverride)
        printf '{"deployments":[{"booted":true,"packages":[],"requested-packages":[],"requested-local-packages":[],"requested-local-fileoverride-packages":["irlume-0.98.0-1.fc44.x86_64"]}]}\n'
        ;;
      staged_local)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": false,
      "staged": true,
      "packages": [],
      "requested-packages": [],
      "requested-local-packages": ["irlume-0.98.0-1.fc44.x86_64"]
    },
    {
      "booted": true,
      "osname": "fedora",
      "packages": [],
      "requested-packages": [],
      "requested-local-packages": []
    }
  ]
}
JSON
        ;;
      booted_first_staged_second)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": true,
      "osname": "fedora",
      "packages": [],
      "requested-packages": [],
      "requested-local-packages": []
    },
    {
      "booted": false,
      "staged": true,
      "packages": [],
      "requested-packages": [],
      "requested-local-packages": ["irlume-0.98.0-1.fc44.x86_64"]
    }
  ]
}
JSON
        ;;
      large_oci_manifest)
        # Simulate a real OCI Fedora Atomic / Universal Blue deployment carrying
        # a >60 KiB escaped JSON string in base-commit-meta["ostree.manifest"].
        printf '{"deployments":[{"booted":true,"container-image-reference":"ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable","base-commit-meta":{"ostree.manifest":"'
        awk 'BEGIN { s = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for (i = 0; i < 1024; i++) printf "%s", s }'
        printf '"},"packages":[],"requested-packages":[],"requested-local-packages":[]}]}\n'
        ;;
      layered_arch)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": true,
      "osname": "fedora",
      "packages": ["irlume"],
      "requested-packages": ["irlume.x86_64", "irlume-kcm", "irlume-selinux"],
      "requested-local-packages": []
    }
  ]
}
JSON
        ;;
      baked_bootc)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": true,
      "container-image-reference": "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable",
      "base-commit-meta": {
        "requested-packages": ["irlume"]
      },
      "requested-packages": ["vim", "irlume-kcm"],
      "requested-local-packages": []
    }
  ]
}
JSON
        ;;
      baked_bootc_inactive_req)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": true,
      "container-image-reference": "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable",
      "packages": ["vim"],
      "requested-packages": ["vim", "irlume"],
      "requested-local-packages": []
    }
  ]
}
JSON
        ;;
      baked_bootc_origin)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": true,
      "origin": "ostree-image-unverified-registry:ghcr.io/ublue-os/bluefin:stable",
      "packages": [],
      "requested-packages": [],
      "requested-local-packages": []
    }
  ]
}
JSON
        ;;
      baked_ostree)
        cat <<'JSON'
{
  "deployments": [
    {
      "booted": true,
      "osname": "fedora",
      "requested-packages": ["vim"],
      "requested-local-packages": []
    }
  ]
}
JSON
        ;;
      malformed)
        printf '{not valid json\n'
        ;;
      error)
        exit 1
        ;;
      *) exit 99 ;;
    esac
    exit 0
    ;;
  install)
    shift
    local_rpm=0
    unchanged_77=0
    uninstall_specs=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --idempotent) ;;
        --unchanged-exit-77) unchanged_77=1 ;;
        --uninstall)
          shift
          [ $# -gt 0 ] || exit 97
          uninstall_specs="${uninstall_specs} $1 "
          ;;
        /*.rpm)
          local_rpm=1
          release="$TEST_DIR/release/${1##*/}"
          if [ -f "$1" ] && [ -f "$release" ] && [ "$(cat "$1")" = "$(cat "$release")" ]; then
            printf 'rpm-ostree read the verified %s\n' "${1##*/}" >> "$TEST_LOG"
          fi
          ;;
      esac
      shift
    done
    case "${TEST_RPM_OSTREE:-ok}" in
      fail) exit 1 ;;
      copr_fail)
        [ "$local_rpm" -eq 1 ] || exit 1
        ;;
      ok) ;;
      *) exit 99 ;;
    esac
    if [ "$local_rpm" -eq 1 ]; then
      # Real rpm-ostree refuses installing a local RPM while an earlier irlume
      # spec is still requested unless --uninstall <existing-spec> is passed in
      # the same atomic transaction.
      case "${TEST_OSTREE_JSON:-fresh}" in
        layered)
          case "$uninstall_specs" in
            *" irlume "*) ;;
            *) printf 'error: Package irlume is already requested\n' >&2; exit 1 ;;
          esac
          ;;
        layered_arch)
          case "$uninstall_specs" in
            *" irlume.x86_64 "*) ;;
            *) printf 'error: Package irlume.x86_64 is already requested\n' >&2; exit 1 ;;
          esac
          case "$uninstall_specs" in
            *" irlume-kcm "*|*" irlume-selinux "*)
              printf 'error: must not uninstall irlume subpackages\n' >&2
              exit 96
              ;;
          esac
          ;;
        layered_local)
          case "$uninstall_specs" in
            *" irlume-0.98.0-1.fc44.x86_64 "*) ;;
            *) printf 'error: Local package irlume-0.98.0-1.fc44.x86_64 conflicts\n' >&2; exit 1 ;;
          esac
          ;;
      esac
      exit 0
    fi
    # Repo install (`irlume`):
    case "${TEST_OSTREE_JSON:-fresh}" in
      layered|layered_arch)
        if [ "$unchanged_77" -eq 1 ]; then
          exit 77
        fi
        exit 0
        ;;
      layered_local|layered_fileoverride|staged_local|booted_first_staged_second)
        case "$uninstall_specs" in
          *" irlume-0.98.0-1.fc44.x86_64 "*) exit 0 ;;
          *) printf 'error: Local package irlume-0.98.0-1.fc44.x86_64 conflicts with repo irlume\n' >&2; exit 1 ;;
        esac
        ;;
      *) exit 0 ;;
    esac
    ;;
  *) exit 98 ;;
esac
EOF
cat > "$work/bin/bootc" <<'EOF'
#!/bin/sh
printf 'bootc %s\n' "$*" >> "$TEST_LOG"
exit 0
EOF
chmod +x "$work"/bin/curl "$work"/bin/gpg "$work"/bin/gpgconf "$work"/bin/add-apt-repository "$work"/bin/apt-get \
  "$work"/bin/dnf "$work"/bin/yay "$work"/bin/rpm "$work"/bin/systemctl "$work"/bin/id \
  "$work"/bin/dpkg-query "$work"/bin/dpkg "$work"/bin/pacman "$work"/bin/vercmp "$work"/bin/sudo \
  "$work"/bin/install "$work"/bin/rpm-ostree "$work"/bin/bootc

# Where install.sh says to report a problem, as stderr shows it without colour.
security_email='security@irlume.org'
security_url='https://irlume.org/security/#disclosure'
chooser_url='https://github.com/archledger/irlume/issues/new/choose'
block='[irlume] Security problem (a photo, video, mask or another person got in,
[irlume] face sign-in worked without your face, or face data was exposed),
[irlume] or not sure? Never post it publicly. Report it privately by email:
[irlume] security@irlume.org
[irlume] Details and PGP key: https://irlume.org/security/#disclosure
[irlume] Anything else: https://github.com/archledger/irlume/issues/new/choose
[irlume] Your own words are fine; paste the lines above, not the sudo prompt.'

failed=0
label=""
fail() {
  echo "FAIL: $1" >&2
  { echo "--- calls"; cat "$work/log"; echo "--- stdout"; cat "$work/stdout"
    echo "--- stderr"; cat "$work/stderr"; echo "---"; } >&2
  failed=1
}

# install <os-release text> <ppa mode> [release mode] [daemon mode] [apt mode] [TMPDIR]:
# one run of the copy, with TMPDIR set to a fresh, empty $work/tmp or to the
# sixth argument. Its status lands in $rc, its streams in $work/stdout and
# $work/stderr, $work/plain holds stderr without colour, and $leftover lists
# what the run left in $work/tmp.
install() {
  rm -f "$work/os-release" "$work/usr-lib-os-release"
  case "${TEST_OS_RELEASE_LOCATION:-etc}" in
    etc) printf '%s\n' "$1" > "$work/os-release" ;;
    usr) printf '%s\n' "$1" > "$work/usr-lib-os-release" ;;
    none) ;;
    *) fail "$label: unknown TEST_OS_RELEASE_LOCATION=${TEST_OS_RELEASE_LOCATION}" ;;
  esac
  : > "$work/log"
  rm -rf "${work:?}/tmp" "${work:?}/rpm-installed-evr" "${work:?}/root"
  mkdir -p "$work/tmp" "$work/root/run" "$work/root/etc/yum.repos.d" "$work/root/usr/bin" "$work/root/usr/sbin"
  [ "${TEST_OSTREE:-0}" != "1" ] || : > "$work/root/run/ostree-booted"
  [ "${TEST_STEAMOS_BIN:-0}" != "1" ] || : > "$work/root/usr/bin/steamos-readonly"
  [ "${TEST_TRANSACTIONAL_BIN:-0}" != "1" ] || : > "$work/root/usr/sbin/transactional-update"
  [ "${TEST_ABROOT_BIN:-0}" != "1" ] || : > "$work/root/usr/bin/abroot"
  [ "${TEST_COPR_DEST_SYMLINK:-0}" != "1" ] \
    || ln -s "$work/symlink-target" "$work/root/etc/yum.repos.d/_copr:copr.fedorainfracloud.org:archledger:irlume.repo"
  case "${TEST_USR_RO:-0}" in
    0)
      printf '25 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n' > "$work/mountinfo"
      ;;
    usr_bind_ro)
      printf '25 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n' > "$work/mountinfo"
      printf '26 25 259:2 /usr /usr ro,relatime shared:2 - ext4 /dev/nvme0n1p2 rw\n' >> "$work/mountinfo"
      ;;
    root_ro)
      printf '25 1 259:2 / / ro,relatime shared:1 - squashfs /dev/loop0 ro\n' > "$work/mountinfo"
      ;;
    usr_rw_over_root_ro)
      printf '25 1 259:2 / / ro,relatime shared:1 - squashfs /dev/loop0 ro\n' > "$work/mountinfo"
      printf '26 25 0:42 / /usr rw,relatime shared:2 - overlay overlay rw\n' >> "$work/mountinfo"
      ;;
    *) fail "$label: unknown TEST_USR_RO=${TEST_USR_RO}" ;;
  esac
  case "${TEST_RPM_STATE:-missing}" in
    installed|installed_same) printf '0:0.99.0-1.fc44\n' > "$work/rpm-installed-evr" ;;
    installed_older) printf '0:0.98.0-1.fc44\n' > "$work/rpm-installed-evr" ;;
    installed_newer) printf '0:1.0.0-1.fc44\n' > "$work/rpm-installed-evr" ;;
    missing|query_error) ;;
    *) fail "$label: unknown TEST_RPM_STATE=${TEST_RPM_STATE}" ;;
  esac
  rc=0
  started=$SECONDS
  apt_mode=${5:-ok}
  report_path=""
  [ "$apt_mode" != report_io_failure ] || report_path=/dev/full
  set -- env --default-signal=HUP,INT,TERM -i PATH="$work/bin" HOME="$work" TMPDIR="${6:-$work/tmp}" TERM=dumb \
    CDPATH="${TEST_CDPATH:-}" \
    LC_ALL="${TEST_LC_ALL:-}" \
    IRLUME_FORCE="${TEST_FORCE:-}" \
    IRLUME_UPDATE="${TEST_UPDATE:-}" \
    IRLUME_RELEASE_PKG="${TEST_RELEASE_PKG:-}" \
    IRLUME_INSECURE_NO_SIG="${TEST_INSECURE_NO_SIG:-}" \
    TEST_LOG="$work/log" TEST_DIR="$work" \
    TEST_PPA="$2" TEST_RELEASE="${3:-none}" TEST_DAEMON="${4:-active}" TEST_APT="${5:-ok}" \
    TEST_DEB_STATE="${TEST_DEB_STATE:-missing}" TEST_ARCH_STATE="${TEST_ARCH_STATE:-missing}" \
    TEST_RPM_STATE="${TEST_RPM_STATE:-missing}" TEST_DNF="${TEST_DNF:-fail}" \
    TEST_COPR_REPO="${TEST_COPR_REPO:-valid}" TEST_RPM_OSTREE="${TEST_RPM_OSTREE:-ok}" \
    TEST_OSTREE_JSON="${TEST_OSTREE_JSON:-fresh}" \
    TEST_UNAME_M="${TEST_UNAME_M:-x86_64}" TEST_UID="${TEST_UID:-1000}" \
    TEST_SUDO_FAIL="${TEST_SUDO_FAIL:-0}" TEST_SUDO_NOPASSWD="${TEST_SUDO_NOPASSWD:-0}" \
    TEST_GPG_HAS_KEY="${TEST_GPG_HAS_KEY:-0}" \
    TEST_YAY="${TEST_YAY:-fail}" TEST_PARU="${TEST_PARU:-ok}" \
    TEST_ADD_APT_REPO="${TEST_ADD_APT_REPO:-ok}" TEST_LOG_CURL_ARGS="${TEST_LOG_CURL_ARGS:-0}" \
    TEST_LOG_GPGCONF="${TEST_LOG_GPGCONF:-0}" \
    TEST_SIGNAL="${sig:-}" TEST_REPORT_PATH="$report_path" TEST_KEY_FP="$key_fp" sh "$work/install.sh"
  if [ "$apt_mode" = stdin_pkg ]; then
    printf 'keep-local-conffile\n' | "$@" > "$work/stdout" 2> "$work/stderr" || rc=$?
  else
    "$@" > "$work/stdout" 2> "$work/stderr" || rc=$?
  fi
  elapsed=$((SECONDS - started))
  sed 's/\x1b\[[0-9;]*m//g' "$work/stderr" > "$work/plain"
  leftover="$(ls -A "$work/tmp")" || leftover="(the run removed TMPDIR itself)"
  [ ! -s "$work/stdout" ] || fail "$label: wrote to stdout; install.sh writes only to stderr"
}

# fetch_one <SHA256SUMS text> <match>: one call of fetch_verified <match> in
# the second copy, with the release served as under listed, its SHA256SUMS
# holding the text given, and TMPDIR a fresh, empty $work/tmp. Its status
# lands in $rc, its streams in $work/stdout and $work/stderr, $work/plain
# holds stderr without colour, and $leftover lists what the call left in
# $work/tmp.
fetch_one() {
  printf '%s\n' "$1" > "$work/SHA256SUMS.listed"
  : > "$work/log"
  rm -rf "$work/tmp"
  mkdir "$work/tmp"
  rc=0
  env --default-signal=HUP,INT,TERM -i PATH="$work/bin" HOME="$work" TMPDIR="$work/tmp" TERM=dumb \
    TEST_LOG="$work/log" TEST_DIR="$work" \
    TEST_PPA=lists TEST_RELEASE=listed TEST_DAEMON=active TEST_APT=ok \
    TEST_KEY_FP="$key_fp" sh "$work/fetch-verified.sh" "$2" > "$work/stdout" 2> "$work/stderr" || rc=$?
  sed 's/\x1b\[[0-9;]*m//g' "$work/stderr" > "$work/plain"
  leftover="$(ls -A "$work/tmp")" || leftover="(the run removed TMPDIR itself)"
}

want_rc() { [ "$rc" = "$1" ] || fail "$label: exit status $rc, want $1"; }
want_err() { grep -qF -- "$1" "$work/plain" || fail "$label: stderr lacks: $1"; }
want_no_err() { if grep -qF -- "$1" "$work/plain"; then fail "$label: stderr has: $1"; fi; }
# want_lines <count> <text>: the number of stderr lines that hold the text.
want_lines() {
  n="$(grep -cF -- "$2" "$work/plain" || true)"
  [ "$n" = "$1" ] || fail "$label: $n stderr lines hold $2, want $1"
}
want_called() { grep -qxF -- "$1" "$work/log" || fail "$label: never called: $1"; }
# The run left nothing in its TMPDIR: no download directory, no partial or
# whole download, no PPA index.
want_no_download() {
  [ -z "$leftover" ] || fail "$label: left in TMPDIR: $(printf '%s' "$leftover" | tr '\n' ' ')"
}

# A run that ends with where to report a problem: the whole block, once, in
# order, and each URL on exactly the given number of lines (the security URL
# is on two when a verification line names it as well).
want_block() {
  want_lines "${1:-1}" "$security_email"
  want_lines "${1:-1}" "$security_url"
  want_lines 1 "$chooser_url"
  want_lines 1 'Your own words are fine; paste the lines above, not the sudo prompt.'
  # The block follows one empty [irlume] line.
  [[ $'\n'"$(cat "$work/plain")"$'\n' == *$'\n''[irlume] '$'\n'"$block"$'\n'* ]] \
    || fail "$label: stderr lacks the where-to-report lines in order"
}
want_no_block() {
  want_no_err "$security_email"
  want_no_err "$security_url"
  want_no_err "$chooser_url"
  want_no_err 'Your own words are fine'
}
want_noop() {
  want_rc 0
  want_err 'Nothing was changed.'
  want_no_err 'installed; the irlume daemon is active.'
  if grep -q '^systemctl enable ' "$work/log"; then
    fail "$label: re-enabled systemd units on a no-op run"
  fi
  want_no_block
  want_no_download
}
want_ready() {
  want_rc 0
  want_err 'installed; the irlume daemon is active. The machine side is ready.'
  want_no_err 'not active'
  want_no_block
  want_no_download
}
# The release lane failed before it downloaded anything, at a die.
want_no_release() {
  want_rc 1
  want_err 'could not fetch SHA256SUMS from the latest release.'
  want_no_err 'Do not override verification'
  want_no_err 'The machine side is ready.'
  want_block
  want_no_download
}
# A verification failure: its line, then the private route, in its own lines.
want_verify_failure() {
  want_rc 1
  want_err "$1"
  want_err 'Do not override verification or install the download by hand;'
  [[ $'\n'"$(cat "$work/plain")"$'\n' == *$'\n''[irlume] report it privately by email: '"$security_email"$'\n''[irlume] '"$security_url"$'\n'* ]] \
    || fail "$label: stderr lacks the private route after the verification failure"
  want_no_err 'IRLUME_INSECURE_NO_SIG'
  want_no_err 'The machine side is ready.'
  want_block 2
  want_no_download
}

# run <os-release text> <ppa mode> <want PPA added: yes|no> <want .deb tried: yes|no> <label>
run() {
  label="$5"
  install "$1" "$2"
  added=no; grep -q '^add-apt-repository ' "$work/log" && added=yes
  deb=no; grep -q 'SHA256SUMS' "$work/log" && deb=yes
  [ "$added" = "$3" ] || fail "$5: PPA added: got $added, want $3"
  [ "$deb" = "$4" ] || fail "$5: release .deb tried: got $deb, want $4"
  if [ "$4" = yes ]; then
    # A local .deb still needs the archive's dependency lists, so the
    # machine's existing repositories are refreshed BEFORE the .deb lane
    # starts (the harness's curl refuses SHA256SUMS, which is the first
    # thing the lane fetches, so refresh-before-fetch is what is pinned).
    up=$({ grep -n '^apt-get update$' "$work/log" || true; } | head -n1 | cut -d: -f1)
    fetch=$({ grep -n 'SHA256SUMS' "$work/log" || true; } | head -n1 | cut -d: -f1)
    if [ -z "$up" ] || [ -z "$fetch" ] || [ "$up" -ge "$fetch" ]; then
      fail "$5: release .deb path must refresh apt lists before its first fetch (update=$up fetch=$fetch)"
    fi
    want_no_release
  else
    want_ready
  fi
}

ubuntu='ID=ubuntu
ID_LIKE=debian
VERSION_CODENAME=jammy'
run "$ubuntu" lists yes no "a series the PPA serves"
grep -q 'irlume/ubuntu/dists/jammy/main/binary-amd64/Packages.gz' "$work/log" \
  || fail "the index asked for is this series' binary index"
run "$ubuntu" absent no yes "a series the PPA has no index for"
run "$ubuntu" empty no yes "a series whose index does not list irlume"
run "$ubuntu" offline yes no "the PPA cannot be reached"
run "$ubuntu" server_error yes no "the PPA temporarily returns HTTP 500"
run "$ubuntu" unavailable yes no "the PPA temporarily returns HTTP 503"
run "$ubuntu" rate_limited yes no "the PPA temporarily returns HTTP 429"
run "$ubuntu" no_code no yes "a curl that reports an HTTP error but no code"
run "$ubuntu" garbage yes no "bytes that are not an index"

debian='ID=debian
VERSION_CODENAME=bookworm'
run "$debian" lists no yes "Debian"
if grep -q 'Packages.gz' "$work/log"; then fail "Debian asked the PPA"; fi
run 'ID=linuxmint
ID_LIKE="ubuntu debian"
VERSION_CODENAME=virginia
UBUNTU_CODENAME=jammy' lists no yes "an Ubuntu derivative"
if grep -q 'Packages.gz' "$work/log"; then fail "a derivative asked the PPA"; fi

label="a user who is not root, on a machine without sudo"
mv "$work/bin/sudo" "$work/sudo"
install "$debian" lists
mv "$work/sudo" "$work/bin/sudo"
want_rc 1
want_err 'need root: install sudo, or re-run this as root.'
want_block
want_no_download

label="irlume already installed"
cat > "$work/bin/irlume" <<'EOF'
#!/bin/sh
[ "$*" = --version ] || exit 99
echo "irlume 0.16.0"
EOF
chmod +x "$work/bin/irlume"
install "$debian" lists
rm "$work/bin/irlume"
want_rc 0
want_err 'already installed: irlume 0.16.0 via a manual install'
want_err 'Nothing was changed.'
want_no_block
want_no_download

label="a daemon that is not active after the install"
install "$ubuntu" lists none failed
want_rc 0
want_called 'systemctl is-active irlumed.service'
want_err 'installed, but the irlume daemon is failed, not active.'
want_err 'systemctl status irlumed.service'
want_no_err 'The machine side is ready.'
want_block
want_no_download

label="a system not booted with systemd"
install "$ubuntu" lists none no_systemd
want_rc 0
want_called 'systemctl is-active irlumed.service'
want_err 'installed, but the irlume daemon is unknown, not active.'
want_no_err 'System has not been booted with systemd'
want_no_err 'The machine side is ready.'
want_block
want_no_download

label="Arch, where the AUR helper fails with no die line of the script's own"
install 'ID=arch' lists
want_rc 1
want_called 'yay -S --noconfirm irlume'
# No die line: the exit is set -e's, after the helper's own failure.
if grep -qF $'\033[1;31m' "$work/stderr"; then fail "$label: a die line was printed"; fi
want_block
want_no_download

fedora='ID=fedora
VERSION_ID=44'
label="Fedora, where Copr fails reports Copr outage directly without fetching GitHub release RPMs"
install "$fedora" lists
want_rc 1
want_called 'dnf -y copr enable archledger/irlume'
want_err 'Copr install failed (outage or dnf error). Fedora releases ship through Copr'
if grep -q 'SHA256SUMS' "$work/log"; then fail "$label: fetched GitHub SHA256SUMS on Fedora Copr failure"; fi
want_no_err 'Do not override verification'
want_block
want_no_download

label="a release without its signature"
install "$debian" lists no_sig
want_verify_failure 'SHA256SUMS.asc not found for this release.'

label="a signature that does not verify"
install "$debian" lists bad_sig
want_verify_failure "SHA256SUMS signature did NOT verify against the pinned irlume key $key_fp; refusing to install."

label="a pinned key that cannot be imported"
install "$debian" lists no_import
want_verify_failure 'could not import the pinned irlume key; cannot verify the release signature.'

label="an asset that does not match SHA256SUMS"
install "$debian" lists bad_sum
want_verify_failure 'CHECKSUM MISMATCH on irlume_0.99.0_amd64.deb; refusing to install.'

label="a verified release .deb"
install "$debian" lists good
# want_ready also finds TMPDIR empty: the caller removed the directory, after
# apt-get had read the verified file there (the last check below).
want_ready
want_err 'SHA256SUMS GPG signature verified against the pinned irlume key.'
grep -q '^apt-get install -y .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: the verified .deb was not installed"
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="a verified release .deb that apt-get fails to install"
install "$debian" lists good active fail
want_rc 100
grep -q '^apt-get install -y .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: the verified .deb was not tried"
# No die line: the run exits with apt-get's own status.
if grep -qF $'\033[1;31m' "$work/stderr"; then fail "$label: a die line was printed"; fi
want_no_err 'The machine side is ready.'
want_block
want_no_download

label="a verified release .deb whose name gives no version"
install "$debian" lists no_version
want_rc 1
want_err 'could not parse the release .deb filename: irlume__amd64.deb'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get installed something"; fi
want_no_err 'The machine side is ready.'
want_block
want_no_download

# The release's SHA256SUMS with a NUL byte after its lines. grep counts the
# one .deb line but reads the file as binary data and prints no line of it,
# so the line gives no file name.
label="a SHA256SUMS that holds a NUL byte"
{ cat "$work/SHA256SUMS"; printf 'x\000y\n'; } > "$work/SHA256SUMS.listed"
printed="$(grep '_amd64\.deb$' "$work/SHA256SUMS.listed" 2>/dev/null || true)"
if [ "$(grep -c '_amd64\.deb$' "$work/SHA256SUMS.listed")" != 1 ] || [ -n "$printed" ]; then
  fail "$label: grep does not count the .deb line once and print nothing for a file that holds a NUL byte"
fi
install "$debian" lists listed
want_rc 1
want_err "the SHA256SUMS entry for '_amd64.deb' is not a plain file name; refusing to download it."
n="$(grep -c '^curl ' "$work/log" || true)"
[ "$n" = 2 ] || fail "$label: curl ran $n times, want 2 (SHA256SUMS and its signature)"
want_no_err 'downloading '
if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get installed something"; fi
want_block
want_no_download

label="SIGTERM to the script's shell alone while apt-get installs the release .deb"
rm -f "$work/apt-done"
install "$debian" lists good active signal_shell
# apt-get outlives the shell that started it: wait up to 20 seconds for it.
n=0
while [ ! -e "$work/apt-done" ] && [ "$n" -lt 200 ]; do sleep 0.1; n=$((n + 1)); done
[ -e "$work/apt-done" ] || fail "$label: the stand-in apt-get did not finish"
if grep -q '^apt-get: the shell outlived SIGTERM$' "$work/log"; then
  fail "$label: the shell outlived SIGTERM, so the signal is ignored or blocked where this test runs"
fi
want_rc 143
# The file was still there when apt-get read it, after the shell had ended:
# the parent's signal trap runs on_exit at once, and its job-state check
# leaves a running or suspended package child's directory in place.
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'
want_no_err 'The machine side is ready.'

label="SIGTERM during package installation with an unwritable job report"
rm -f "$work/apt-done"
install "$debian" lists good active report_io_failure
n=0
while [ ! -e "$work/apt-done" ] && [ "$n" -lt 200 ]; do sleep 0.1; n=$((n + 1)); done
[ -e "$work/apt-done" ] || fail "$label: the stand-in apt-get did not finish"
want_rc 143
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'
want_no_err 'The machine side is ready.'
want_block

label="a directory made at the download directory's path after the install"
rm -f "$work/deb-path"
install "$debian" lists good remake
want_rc 0
want_err 'installed; the irlume daemon is active. The machine side is ready.'
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'
if grep -q '^systemctl: the download directory is still there$' "$work/log"; then
  fail "$label: the download directory was still there after the install"
fi
if [ -f "$work/deb-path" ]; then
  made="$(dirname "$(cat "$work/deb-path")")/not-this-run"
  [ -e "$made" ] || fail "$label: the run's exit removed $made"
else
  fail "$label: apt-get installed no local .deb"
fi

label="a release download that breaks off"
install "$debian" lists cut
want_rc 1
want_err 'download of irlume_0.99.0_amd64.deb failed.'
want_no_err 'Do not override verification'
want_no_err 'The machine side is ready.'
want_block
want_no_download

for sig in HUP INT TERM; do
  case "$sig" in
    HUP) sig_rc=129 ;;
    INT) sig_rc=130 ;;
    TERM) sig_rc=143 ;;
  esac
  label="a release download interrupted by SIG$sig"
  install "$debian" lists "interrupt_$sig"
  if grep -q '^curl outlived ' "$work/log"; then
    fail "$label: the stand-in curl outlived SIG$sig, so the signal is ignored or blocked where this test runs"
  fi
  want_rc "$sig_rc"
  want_called 'curl https://github.com/archledger/irlume/releases/latest/download/irlume_0.99.0_amd64.deb'
  # The signal ended the download: no die after it, no verification.
  want_no_err 'download of irlume_0.99.0_amd64.deb failed.'
  want_no_err 'verifying checksum'
  if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get installed something"; fi
  want_block
  want_no_download
done

label="a TMPDIR that does not exist"
install "$debian" lists good active ok "$work/missing"
want_rc 1
want_err 'could not create a temporary directory for the download.'
if grep -q 'SHA256SUMS\|^curl refused' "$work/log"; then fail "$label: fetched without a temporary directory"; fi
[ ! -e "$work/missing" ] || fail "$label: created $work/missing"
want_block

# fetch_verified, called by itself, with a SHA256SUMS line its pattern
# selects whose name is not a plain file name. The checksum is the release
# .deb's, so the name is the only thing wrong with the line.
deb_sum="$(sed -n 's/^\([0-9a-f]\{64\}\)  irlume_0\.99\.0_amd64\.deb$/\1/p' "$work/SHA256SUMS")"
[ -n "$deb_sum" ] \
  || { echo "test-install-script: the release fixture lists no amd64 .deb" >&2; exit 1; }
# want_name_refused <match> <name in the SHA256SUMS line>
want_name_refused() {
  label="fetch_verified '$1', whose SHA256SUMS line names $2"
  fetch_one "$deb_sum  $2" "$1"
  want_rc 1
  want_err "the SHA256SUMS entry for '$1' is not a plain file name; refusing to download it."
  want_called 'curl https://github.com/archledger/irlume/releases/latest/download/SHA256SUMS'
  want_called 'curl https://github.com/archledger/irlume/releases/latest/download/SHA256SUMS.asc'
  n="$(grep -c '^curl ' "$work/log" || true)"
  [ "$n" = 2 ] || fail "$label: curl ran $n times, want 2 (SHA256SUMS and its signature)"
  want_no_err 'downloading '
  [ ! -s "$work/stdout" ] || fail "$label: gave its caller a path"
  want_no_download
}
want_name_refused 'a/b' 'a/b'
want_name_refused '..' '..'
want_name_refused '.' '.'

# These signals land after fetch_verified returns and before install_verified
# clears download_dir, the top-level window the fetch subshell does not cover.
for sig in HUP INT TERM; do
  case "$sig" in
    HUP) sig_rc=129 ;;
    INT) sig_rc=130 ;;
    TERM) sig_rc=143 ;;
  esac
  label="SIG$sig after the verified .deb and before apt-get"
  install "$debian" lists good active "early_$sig"
  want_rc "$sig_rc"
  want_called 'curl https://github.com/archledger/irlume/releases/latest/download/irlume_0.99.0_amd64.deb'
  if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get started"; fi
  want_block
  want_no_download
done

# Signals at the two sides of the package child. Before launch the parent's
# cleanup still owns the download. After wait reaps the child it owns it
# again, before download_dir is restored.
for boundary in pre_launch post_wait; do
  for sig in HUP INT TERM; do
    case "$sig" in
      HUP) sig_rc=129 ;;
      INT) sig_rc=130 ;;
      TERM) sig_rc=143 ;;
    esac
    label="SIG$sig in the $boundary package boundary"
    install "$debian" lists good active "$boundary"
    want_rc "$sig_rc"
    want_called 'curl https://github.com/archledger/irlume/releases/latest/download/irlume_0.99.0_amd64.deb'
    if [ "$boundary" = pre_launch ]; then
      if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get started"; fi
    else
      want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'
    fi
    want_no_err 'The machine side is ready.'
    want_block
    want_no_download
  done
done

if [ "$has_background_package" = 1 ]; then
  # This signal is after the child exists and before wait starts. apt-get
  # waits for the installer to end, then must still find the verified file.
  for sig in HUP INT TERM; do
    case "$sig" in
      HUP) sig_rc=129 ;;
      INT) sig_rc=130 ;;
      TERM) sig_rc=143 ;;
    esac
    label="SIG$sig after launch and before wait"
    rm -f "$work/apt-done"
    install "$debian" lists good active post_launch
    n=0
    while [ ! -e "$work/apt-done" ] && [ "$n" -lt 200 ]; do sleep 0.1; n=$((n + 1)); done
    [ -e "$work/apt-done" ] || fail "$label: the stand-in apt-get did not finish"
    want_rc "$sig_rc"
    want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'
    want_no_err 'The machine side is ready.'
    want_block
  done

  # Without job control, an asynchronous child can inherit SIGINT ignored.
  # Its local reset followed by exec must make this a normal status-130 exit.
  label="SIGINT disposition in the package child"
  install "$debian" lists good active child_int
  want_rc 130
  grep -q '^apt-get install -y .*/irlume_0.99.0_amd64.deb$' "$work/log" \
    || fail "$label: apt-get did not start"
  want_no_err 'The machine side is ready.'
  want_no_err 'apt-get: SIGINT was ignored'
  want_block
  want_no_download
fi

label="a conffile response reaches the asynchronous package child"
install "$debian" lists good active stdin_pkg
want_ready
want_called 'apt-get stdin: keep-local-conffile'
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

for sig in HUP INT TERM; do
  case "$sig" in
    HUP) sig_rc=129 ;;
    INT) sig_rc=130 ;;
    TERM) sig_rc=143 ;;
  esac
  label="SIG$sig only to the installer during an active fetch"
  install "$debian" lists fetch_delay active
  want_rc "$sig_rc"
  [ "$elapsed" -lt 5 ] || fail "$label: the active download was not cancelled promptly (${elapsed}s)"
  want_called 'curl https://github.com/archledger/irlume/releases/latest/download/irlume_0.99.0_amd64.deb'
  if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get started"; fi
  want_block
  want_no_download

done

if [ "$has_async_fetch" = 1 ]; then
  for sig in HUP INT TERM; do
    case "$sig" in
      HUP) sig_rc=129 ;;
      INT) sig_rc=130 ;;
      TERM) sig_rc=143 ;;
    esac
    label="SIG$sig after fetch wait and before the answer is read"
    install "$debian" lists fetch_after_wait active
    want_rc "$sig_rc"
    want_called 'curl https://github.com/archledger/irlume/releases/latest/download/irlume_0.99.0_amd64.deb'
    if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get started"; fi
    want_block
    want_no_download
  done
fi

label="a failed jobs query preserves the package of an active child"
probe_dir="$work/probe-query-failure"
mkdir "$probe_dir"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  sh "$work/lifecycle-probes.sh" query_failure > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
want_rc 143
[ -f "$probe_dir/package/asset" ] \
  || fail "$label: removed the verified package after a failed job query"
: > "$probe_dir/finish"
n=0
while [ ! -e "$probe_dir/child-finished" ] && [ "$n" -lt 200 ]; do sleep 0.05; n=$((n + 1)); done
[ -e "$probe_dir/child-finished" ] || fail "$label: active child did not stop"

for published in 42 143 0; do
  expected="$published"
  [ "$published" -ne 0 ] || expected=1
  label="published $published keep status and cleanup disposition"
  probe_dir="$work/probe-keep-$published"
  mkdir "$probe_dir"
  rc=0
  env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
    sh "$work/lifecycle-probes.sh" keep_status "$published" "$expected" \
    > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
  if [ "$rc" -ne 0 ]; then
    fail "$label: $(cat "$work/probe-stderr")"
  fi
done

check_legacy_sentinels() {
  for suffix in .command-complete .command-complete.part .command-jobs \
    .command-child-jobs .fetch-complete .fetch-complete.part .fetch-jobs; do
    case "${2:-}:$suffix" in
      outer:.fetch-complete.part|command:.command-complete.part) continue ;;
    esac
    [ "$(cat "${1}${suffix}" 2>/dev/null)" = outside ] \
      || fail "$label: changed or removed foreign $1$suffix"
  done
}

for marker_mode in outer command; do
  label="shared-directory $marker_mode marker symlink cannot truncate another file"
  probe_dir="$work/probe-markers-$marker_mode"
  mkdir "$probe_dir"
  marker_probe=shared_tmp_markers
  [ "$marker_mode" = outer ] || marker_probe=command_markers
  rc=0
  env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
    TEST_ATTACK_PART="$marker_mode" \
    sh "$work/lifecycle-probes.sh" "$marker_probe" \
    > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
  want_rc 0
  [ "$(cat "$probe_dir/protected-target")" = protected-content ] \
    || fail "$label: publication followed a legacy symlink"
  [ "$(cat "$probe_dir/$marker_mode-record" 2>/dev/null)" = '0 -' ] \
    || fail "$label: missing publication record"
  private_tmp="$(cat "$probe_dir/tmp-path")"
  check_legacy_sentinels "$private_tmp" "$marker_mode"
done

label="private parent-owned fetch completion record"
for published in '42 -' '143 -' '42 keep' '143 keep'; do
  probe_dir="$work/probe-parent-${published%% *}-${published##* }"
  mkdir "$probe_dir"
  rc=0
  env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
    sh "$work/lifecycle-probes.sh" parent_failure "$published" \
    > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
  want_rc "${published%% *}"
  private_tmp="$(cat "$probe_dir/tmp-path")"
  [ "$(cat "$private_tmp/.fetch-complete" 2>/dev/null)" = "$published" ] \
    || fail "$label: wanted $published after publication or recording failed"
  check_legacy_sentinels "$private_tmp"
done

label="main exit removes no foreign legacy marker"
probe_dir="$work/probe-main-cleanup"
mkdir "$probe_dir"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  sh "$work/lifecycle-probes.sh" main_cleanup > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
want_rc 143
check_legacy_sentinels "$(cat "$probe_dir/tmp-path")"

label="fetch completion and job report stay private"
probe_dir="$work/probe-fetch-paths"
mkdir "$probe_dir"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  sh "$work/lifecycle-probes.sh" fetch_private_paths \
  > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
want_rc 0
private_tmp="$(cat "$probe_dir/tmp-path")"
[ "$(sed -n 1p "$probe_dir/fetch-wait-args")" = "$private_tmp/.fetch-complete" ] \
  || fail "$label: completion path changed"
[ "$(sed -n 2p "$probe_dir/fetch-wait-args")" = "$private_tmp/.fetch-jobs" ] \
  || fail "$label: job-report path changed"
check_legacy_sentinels "$private_tmp"

label="package job reports stay in the private package directory"
probe_dir="$work/probe-package-report"
mkdir "$probe_dir"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  sh "$work/lifecycle-probes.sh" package_report > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
want_rc 143
[ "$(cat "$probe_dir/job-capture-path" 2>/dev/null)" = "$probe_dir/package/.package-jobs" ] \
  || fail "$label: job capture used $(cat "$probe_dir/job-capture-path" 2>/dev/null)"
[ -f "$probe_dir/package/asset" ] || fail "$label: removed the asset after a failed query"
n=0
while [ ! -e "$probe_dir/child-read" ] && [ "$n" -lt 260 ]; do sleep 0.05; n=$((n + 1)); done
[ -e "$probe_dir/child-read" ] || fail "$label: active package child did not finish reading the asset; $(cat "$probe_dir/package-child-progress" 2>/dev/null)"


label="standalone temporary creation failure never publishes"
probe_dir="$work/probe-standalone-creation"
mkdir "$probe_dir"
[ ! -e "$probe_dir/missing" ] || fail "$label: missing-directory fixture exists"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  TMPDIR="$probe_dir/missing" \
  sh "$work/lifecycle-probes.sh" standalone_creation_failure \
  > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
want_rc 1
grep -qF 'could not create a temporary directory for the download.' "$work/probe-stderr" \
  || fail "$label: did not exercise the real one-argument creation failure"
[ ! -e "$probe_dir/publication-attempt" ] \
  || fail "$label: $(cat "$probe_dir/publication-attempt")"
[ ! -e "$probe_dir/missing" ] || fail "$label: created the intentionally missing directory"

label="an expired signature that prints EXPSIG and VALIDSIG and exits 1"
install "$debian" lists expsig
want_verify_failure "SHA256SUMS signature did NOT verify against the pinned irlume key $key_fp; refusing to install."

label="a verification failure where gpg exits 1 despite GOODSIG and VALIDSIG"
install "$debian" lists validsig_nonzero
want_verify_failure "SHA256SUMS signature did NOT verify against the pinned irlume key $key_fp; refusing to install."

label="a signature without GOODSIG (EXPSIG + VALIDSIG with exit 0)"
install "$debian" lists no_goodsig
want_verify_failure "SHA256SUMS signature did NOT verify against the pinned irlume key $key_fp; refusing to install."

label="an unanchored VALIDSIG line"
install "$debian" lists unanchored_validsig
want_verify_failure "SHA256SUMS signature did NOT verify against the pinned irlume key $key_fp; refusing to install."

label="Debian reinstall over residual deinstall ok config-files record installs candidate"
TEST_DEB_STATE=residual_same install "$debian" lists good
want_ready
grep -q '^apt-get install -y .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: residual config record caused installer to skip reinstalling the .deb"
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="Debian reinstall over half-configured record installs candidate"
TEST_DEB_STATE=half_configured install "$debian" lists good
want_ready
grep -q '^apt-get install -y .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: half-configured record caused installer to skip installing the .deb"
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="Debian equal installed version is skipped as already current"
TEST_DEB_STATE=installed_same install "$debian" lists good
want_noop
want_err 'release .deb 0.99.0 is not newer than the installed 0.99.0; already current.'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get installed an equal version"; fi

label="Debian older installed version upgrades cleanly without re-enabling disabled units"
TEST_DEB_STATE=installed_older install "$debian" lists good
want_ready
grep -q '^apt-get install -y .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: older installed version was not upgraded"
if grep -q '^systemctl enable ' "$work/log"; then fail "$label: re-enabled units on upgrade"; fi
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="Debian newer installed version is never downgraded"
TEST_DEB_STATE=installed_newer install "$debian" lists good
want_noop
want_err 'release .deb 0.99.0 is not newer than the installed 1.0.0; already current.'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get downgraded a newer version"; fi

label="Debian hold ok installed equal version is neither purged nor reinstalled"
mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
TEST_DEB_STATE=hold_same install "$ubuntu" lists good
mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
want_noop
want_err 'release .deb 0.99.0 is not newer than the installed 0.99.0; already current.'
if grep -q '^apt-get purge ' "$work/log"; then fail "$label: apt-get purged a held package"; fi
if grep -q '^apt-get install -y .*/irlume_' "$work/log"; then fail "$label: apt-get reinstalled an equal held version"; fi

label="Debian hold ok installed older version is preserved and requires administrator unhold"
mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
TEST_DEB_STATE=hold_older install "$ubuntu" lists good
mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
want_rc 1
want_err 'irlume 0.98.0 is held by apt/dpkg; refusing automatic upgrade to 0.99.0. Unhold it first with: sudo apt-mark unhold irlume'
if grep -q '^apt-get purge ' "$work/log"; then fail "$label: apt-get purged an older held package"; fi
if grep -q '^apt-get install -y .*/irlume_' "$work/log"; then fail "$label: apt-get attempted to overwrite a held package"; fi
want_block
want_no_download

label="Direct Debian hold ok installed older version also preserves hold without calling apt-get install"
TEST_DEB_STATE=hold_older install "$debian" lists good
want_rc 1
want_err 'sudo apt-mark unhold irlume'
if grep -q '^apt-get install -y .*/irlume_' "$work/log"; then fail "$label: apt-get attempted to overwrite a held package"; fi
want_block
want_no_download

label="Ubuntu PPA fallback preserves residual deinstall ok config-files without purging"
mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
TEST_DEB_STATE=residual_same install "$ubuntu" lists good
mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
want_ready
if grep -q '^apt-get purge ' "$work/log"; then fail "$label: apt-get purged retained config-files"; fi
grep -q '^apt-get install -y .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: fallback did not install verified .deb over residual config-files"
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="Ubuntu PPA fallback aborts on dpkg-query error without purging"
mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
TEST_DEB_STATE=query_error install "$ubuntu" lists good
mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
want_rc 1
want_err 'could not query installed Debian package state via dpkg-query (exit 2).'
if grep -q '^apt-get purge ' "$work/log"; then fail "$label: apt-get purged despite dpkg-query error"; fi
if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get installed despite dpkg-query error"; fi
want_block
want_no_download

label="Ubuntu PPA fallback never purges broken package before replacement is downloaded and verified"
for bad_rel in none bad_sum no_sig; do
  mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
  TEST_DEB_STATE=half_configured install "$ubuntu" lists "$bad_rel"
  mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
  want_rc 1
  if grep -q '^apt-get purge ' "$work/log"; then
    fail "$label ($bad_rel): apt-get purged before verified replacement was available"
  fi
  want_no_download
done

label="Ubuntu PPA fallback repairs broken states non-destructively via apt-get -f without purging"
for broken_state in half_configured half_installed unpacked; do
  mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
  TEST_DEB_STATE="$broken_state" install "$ubuntu" lists good
  mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
  want_ready
  if grep -q '^apt-get purge ' "$work/log"; then
    fail "$label ($broken_state): apt-get purge ran and risked deleting irlume-kcm, conffiles, and /var/cache/irlume"
  fi
  dl_line="$(grep -n '^curl .*/irlume_0.99.0_amd64.deb$' "$work/log" | head -n1 | cut -d: -f1)"
  inst_line="$(grep -n '^apt-get install -f -y .*/irlume_0.99.0_amd64.deb$' "$work/log" | head -n1 | cut -d: -f1)"
  if [ -z "$dl_line" ] || [ -z "$inst_line" ] || [ "$dl_line" -ge "$inst_line" ]; then
    fail "$label ($broken_state): expected download ($dl_line) < apt-get install -f ($inst_line)"
  fi
  want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'
done

label="Ubuntu PPA fallback does not purge when package is simply absent"
mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
TEST_DEB_STATE=missing install "$ubuntu" lists good
mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
want_ready
if grep -q '^apt-get purge ' "$work/log"; then fail "$label: apt-get purged an absent package"; fi
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="Debian dpkg-query fatal error fails closed without installing"
TEST_DEB_STATE=query_error install "$debian" lists good
want_rc 1
want_err 'could not query installed Debian package state via dpkg-query (exit 2).'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get ran despite dpkg-query error"; fi
want_block
want_no_download

label="Arch release package fresh install under non-English locale"
TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=missing install 'ID=arch' lists good
want_ready
want_called 'pacman -Q irlume'
grep -q '^pacman -U --noconfirm .*/irlume-0.99.0-1-x86_64.pkg.tar.zst$' "$work/log" \
  || fail "$label: pacman -U did not install the release package"
want_called 'pacman read the verified irlume-0.99.0-1-x86_64.pkg.tar.zst'

label="Arch release package tolerates pacman.conf warnings and ignores caller ./irlume CWD"
mkdir -p "$work/caller-cwd/irlume"
(cd "$work/caller-cwd" && TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=missing_with_warning install 'ID=arch' lists good && [ "$rc" = 0 ] && [ "$failed" = 0 ]) \
  || fail "$label: failed when pacman emitted warnings or caller CWD contained ./irlume"
grep -q '^pacman -U --noconfirm .*/irlume-0.99.0-1-x86_64.pkg.tar.zst$' "$work/log" \
  || fail "$label: pacman -U did not run after warning-prefixed missing package"
want_called 'pacman read the verified irlume-0.99.0-1-x86_64.pkg.tar.zst'

label="Arch release package fails closed when pacman exits 1 with only warnings"
TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=warning_only_error install 'ID=arch' lists good
want_rc 1
want_err 'could not query installed Arch package version via pacman -Q irlume.'
if grep -q '^pacman -U ' "$work/log"; then fail "$label: pacman -U ran on warning-only error"; fi
want_block
want_no_download

label="Arch release package skips equal installed version under non-English locale"
TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=installed_same install 'ID=arch' lists good
want_noop
want_called 'pacman -Q irlume'
want_called 'vercmp 0.99.0-1 0.99.0-1'
want_err 'release package 0.99.0-1 is not newer than the installed 0.99.0-1; already current.'
if grep -q '^pacman -U ' "$work/log"; then fail "$label: pacman -U reinstalled equal version"; fi

label="Arch release package upgrades older installed version"
TEST_RELEASE_PKG=1 TEST_LC_ALL=de_DE.UTF-8 TEST_ARCH_STATE=installed_older install 'ID=arch' lists good
want_ready
want_called 'vercmp 0.99.0-1 0.98.0-1'
grep -q '^pacman -U --noconfirm .*/irlume-0.99.0-1-x86_64.pkg.tar.zst$' "$work/log" \
  || fail "$label: pacman -U did not upgrade older version"
if grep -q '^systemctl enable ' "$work/log"; then fail "$label: re-enabled units on Arch upgrade"; fi
want_called 'pacman read the verified irlume-0.99.0-1-x86_64.pkg.tar.zst'

label="Arch release package never downgrades newer installed irlume"
TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=installed_newer install 'ID=arch' lists good
want_noop
want_err 'already current.'
if grep -q '^pacman -U ' "$work/log"; then fail "$label: pacman -U downgraded newer package"; fi

label="Arch release package refuses conflicting irlume-git (older or newer) before downloading"
for git_state in installed_git_older installed_git_newer; do
  TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE="$git_state" install 'ID=arch' lists good
  want_rc 1
  want_err "conflicts with release package 'irlume'"
  want_err 'sudo pacman -R irlume-git'
  if grep -q '^curl ' "$work/log"; then fail "$label ($git_state): downloaded release package before refusing irlume-git"; fi
  if grep -q '^pacman -U ' "$work/log"; then fail "$label ($git_state): ran pacman -U over irlume-git"; fi
  want_block
  want_no_download
done

label="Arch release package query error fails closed without installing"
TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=query_error install 'ID=arch' lists good
want_rc 1
want_err 'could not query installed Arch package version via pacman -Q irlume.'
if grep -q '^pacman -U ' "$work/log"; then fail "$label: pacman -U ran despite query error"; fi
want_block
want_no_download

label="Arch release package malformed pacman -Q output fails closed without installing"
TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=malformed_output install 'ID=arch' lists good
want_rc 1
want_err 'could not parse installed Arch package version from pacman -Q irlume.'
if grep -q '^pacman -U ' "$work/log"; then fail "$label: pacman -U ran despite malformed query output"; fi
want_block
want_no_download

label="Arch release package works with a relative TMPDIR"
mkdir -p "$work/reltmp"
if ! (
  cd "$work"
  TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=missing \
    install 'ID=arch' lists good active ok reltmp
  [ "$rc" = 0 ] && [ "$failed" = 0 ]
); then
  fail "$label: Arch release installation failed with relative TMPDIR"
fi
grep -q '^pacman -U --noconfirm /.*/reltmp/.*/irlume-0.99.0-1-x86_64.pkg.tar.zst$' "$work/log" \
  || fail "$label: pacman -U did not receive an absolute package path"
want_called 'pacman read the verified irlume-0.99.0-1-x86_64.pkg.tar.zst'
[ -z "$(ls -A "$work/reltmp")" ] || fail "$label: relative TMPDIR was not cleaned up"

# --- IRLUME_FORCE=1 reinstall regressions -----------------------------------
make_fake_irlume() {
  cat > "$work/bin/irlume" <<'EOF'
#!/bin/sh
[ "$*" = --version ] || exit 99
echo "irlume 0.99.0"
EOF
  chmod +x "$work/bin/irlume"
}

label="IRLUME_FORCE=1 Debian release .deb reinstalls equal installed version with --reinstall"
make_fake_irlume
TEST_FORCE=1 TEST_DEB_STATE=installed_same install "$debian" lists good
rm "$work/bin/irlume"
want_ready
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_no_err 'already current.'
grep -q '^apt-get install -y --reinstall .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: apt-get install did not pass --reinstall for the verified .deb"
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="IRLUME_FORCE=1 Debian release .deb refuses to downgrade when a newer version is installed"
make_fake_irlume
TEST_FORCE=1 TEST_DEB_STATE=installed_newer install "$debian" lists good
rm "$work/bin/irlume"
want_noop
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_err 'release .deb 0.99.0 is older than the installed 1.0.0; refusing to downgrade.'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get downgraded a newer Debian package"; fi

label="IRLUME_FORCE=1 Debian release .deb still refuses overwriting a held package"
make_fake_irlume
TEST_FORCE=1 TEST_DEB_STATE=hold_same install "$debian" lists good
rm "$work/bin/irlume"
want_rc 1
want_err 'irlume 0.99.0 is held by apt/dpkg; refusing automatic upgrade to 0.99.0. Unhold it first with: sudo apt-mark unhold irlume'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: apt-get ran on a held package"; fi
want_block
want_no_download

label="IRLUME_UPDATE=1 Debian release .deb stays upgrade-only even with IRLUME_FORCE=1"
make_fake_irlume
TEST_FORCE=1 TEST_UPDATE=1 TEST_DEB_STATE=installed_same install "$debian" lists good
rm "$work/bin/irlume"
want_rc 0
want_err 'IRLUME_UPDATE=1 set; updating from the verified GitHub release lane.'
want_err 'release .deb 0.99.0 is not newer than the installed 0.99.0; already current.'
want_err 'Nothing was changed.'
want_no_err 'release-lane update complete.'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: IRLUME_UPDATE=1 reinstalled an equal version"; fi
want_no_block
want_no_download

label="IRLUME_UPDATE=1 Debian release .deb upgrades older installed version cleanly"
make_fake_irlume
TEST_UPDATE=1 TEST_DEB_STATE=installed_older install "$debian" lists good
rm "$work/bin/irlume"
want_rc 0
want_err 'IRLUME_UPDATE=1 set; updating from the verified GitHub release lane.'
want_err 'release-lane update complete.'
grep -q '^apt-get install -y .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: IRLUME_UPDATE=1 did not upgrade older Debian package"
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'
want_no_block
want_no_download

label="IRLUME_FORCE=1 Ubuntu PPA passes --reinstall to apt-get install"
make_fake_irlume
TEST_FORCE=1 TEST_DEB_STATE=installed_same install "$ubuntu" lists
rm "$work/bin/irlume"
want_ready
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_called 'apt-get install -y --reinstall irlume'

label="IRLUME_FORCE=1 Ubuntu PPA fallback to .deb reinstalls equal installed version with --reinstall"
make_fake_irlume
mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
TEST_FORCE=1 TEST_DEB_STATE=installed_same install "$ubuntu" lists good
mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
rm "$work/bin/irlume"
want_ready
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_no_err 'already current.'
grep -q '^apt-get install -y --reinstall .*/irlume_0.99.0_amd64.deb$' "$work/log" \
  || fail "$label: Ubuntu PPA fallback did not pass --reinstall for the verified .deb"
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="IRLUME_FORCE=1 Arch release package reinstalls equal installed version"
make_fake_irlume
TEST_FORCE=1 TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=installed_same install 'ID=arch' lists good
rm "$work/bin/irlume"
want_ready
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_no_err 'already current.'
grep -q '^pacman -U --noconfirm .*/irlume-0.99.0-1-x86_64.pkg.tar.zst$' "$work/log" \
  || fail "$label: pacman -U did not reinstall equal version under IRLUME_FORCE=1"
want_called 'pacman read the verified irlume-0.99.0-1-x86_64.pkg.tar.zst'

label="IRLUME_FORCE=1 Arch release package refuses to downgrade newer installed irlume"
make_fake_irlume
TEST_FORCE=1 TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=installed_newer install 'ID=arch' lists good
rm "$work/bin/irlume"
want_noop
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_err 'refusing to downgrade.'
if grep -q '^pacman -U ' "$work/log"; then fail "$label: pacman -U downgraded a newer package"; fi

label="IRLUME_UPDATE=1 Arch release package stays upgrade-only even with IRLUME_FORCE=1"
make_fake_irlume
TEST_FORCE=1 TEST_UPDATE=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=installed_same install 'ID=arch' lists good
rm "$work/bin/irlume"
want_rc 0
want_err 'IRLUME_UPDATE=1 set; updating from the verified GitHub release lane.'
want_err 'release package 0.99.0-1 is not newer than the installed 0.99.0-1; already current.'
want_err 'Nothing was changed.'
want_no_err 'release-lane update complete.'
if grep -q '^pacman -U ' "$work/log"; then fail "$label: IRLUME_UPDATE=1 reinstalled equal Arch package"; fi
want_no_block
want_no_download

label="IRLUME_FORCE=1 Fedora Copr upgrades first then reinstalls when NEVR is unchanged"
make_fake_irlume
TEST_FORCE=1 TEST_RPM_STATE=installed_same TEST_DNF=ok install "$fedora" lists
rm "$work/bin/irlume"
want_ready
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_called 'dnf -y copr enable archledger/irlume'
want_called 'dnf -y upgrade irlume'
want_called 'dnf -y reinstall irlume'
if grep -qxF 'dnf -y install irlume' "$work/log"; then fail "$label: used dnf install instead of upgrade+reinstall"; fi

label="IRLUME_FORCE=1 Fedora Copr upgrades older installed RPM without calling mismatched dnf reinstall"
make_fake_irlume
TEST_FORCE=1 TEST_RPM_STATE=installed_older TEST_DNF=ok install "$fedora" lists
rm "$work/bin/irlume"
want_ready
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_called 'dnf -y copr enable archledger/irlume'
want_called 'dnf -y upgrade irlume'
if grep -qxF 'dnf -y reinstall irlume' "$work/log"; then fail "$label: called dnf reinstall after upgrade already changed EVR"; fi

label="IRLUME_FORCE=1 Fedora Copr keeps dnf -y install on fresh (non-RPM) installs"
TEST_FORCE=1 TEST_RPM_STATE=missing TEST_DNF=ok install "$fedora" lists
want_ready
want_called 'dnf -y copr enable archledger/irlume'
want_called 'dnf -y install irlume'
if grep -qxF 'dnf -y reinstall irlume' "$work/log"; then fail "$label: used dnf reinstall on a fresh Fedora install"; fi
if grep -qxF 'dnf -y upgrade irlume' "$work/log"; then fail "$label: used dnf upgrade on a fresh Fedora install"; fi

label="IRLUME_FORCE=1 Fedora Copr refuses downgrade when a newer local RPM is installed without claiming Copr outage"
make_fake_irlume
TEST_FORCE=1 TEST_RPM_STATE=installed_newer TEST_DNF=ok install "$fedora" lists good
rm "$work/bin/irlume"
want_noop
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_err 'installed RPM 0:1.0.0-1.fc44 is not available in Copr'
want_err 'refusing to downgrade.'
want_no_err 'Copr install failed'
if grep -qxF 'dnf -y reinstall irlume' "$work/log"; then fail "$label: called dnf reinstall on a newer local RPM"; fi
if grep -q 'SHA256SUMS' "$work/log"; then fail "$label: fetched GitHub SHA256SUMS"; fi

label="IRLUME_UPDATE=1 Fedora directs user to Copr dnf upgrade without fetching GitHub release RPMs"
make_fake_irlume
TEST_UPDATE=1 TEST_RPM_STATE=installed_older install "$fedora" lists good
rm "$work/bin/irlume"
want_rc 1
want_err 'IRLUME_UPDATE=1 set; updating from the verified GitHub release lane.'
want_err 'Fedora updates ship through Copr, not GitHub release RPMs. Run: sudo dnf upgrade irlume'
if grep -q '^curl ' "$work/log"; then fail "$label: fetched from GitHub on Fedora IRLUME_UPDATE=1"; fi
if grep -q '^dnf ' "$work/log"; then fail "$label: invoked dnf during Fedora IRLUME_UPDATE=1"; fi
want_block
want_no_download

# --- Immutable and image-based Linux host routing & guards ------------------

copr_dest="$work/root/etc/yum.repos.d/_copr:copr.fedorainfracloud.org:archledger:irlume.repo"

label="NixOS prints declarative nixosModules.irlume flake instructions and exits 0 without sudo"
mv "$work/bin/sudo" "$work/sudo"
install 'ID=nixos
VERSION_ID="26.05"' lists
mv "$work/sudo" "$work/bin/sudo"
want_rc 0
want_err 'nixosModules.irlume'
want_err 'services.irlume.enable = true;'
want_err 'docs/user/NIXOS.md'
want_err 'Nothing was changed.'
if [ -s "$work/log" ]; then fail "$label: unexpectedly invoked external tools"; fi
want_no_block
want_no_download

label="NixOS with irlume already installed and IRLUME_UPDATE=1 still prints flake instructions without mutating"
make_fake_irlume
TEST_UPDATE=1 install 'ID=nixos' lists good
rm "$work/bin/irlume"
want_rc 0
want_err 'nixosModules.irlume'
want_err 'Nothing was changed.'
if grep -qE '^(dnf|rpm-ostree|apt-get|pacman) ' "$work/log"; then fail "$label: ran a mutable package manager on NixOS"; fi
want_no_block
want_no_download

label="Mutable Debian with ID_LIKE=nixos does not false-positive as NixOS"
install 'ID=debian
ID_LIKE=nixos
VERSION_CODENAME=bookworm' lists good
want_ready
want_no_err 'nixosModules.irlume'
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="Mutable Fedora Workstation with rpm-ostree and bootc on PATH still uses dnf (no false positive)"
TEST_DNF=ok install "$fedora" lists
want_ready
want_called 'dnf -y copr enable archledger/irlume'
want_called 'dnf -y install irlume'
if grep -q '^rpm-ostree ' "$work/log"; then fail "$label: mutable Fedora invoked rpm-ostree"; fi

label="Writable /usr mounted over read-only / is not misclassified as read-only /usr"
TEST_USR_RO=usr_rw_over_root_ro install "$debian" lists good
want_ready
want_no_err 'Read-only /usr detected'
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="Mutable openSUSE with transactional-update binary on writable /usr does not false-positive as transactional"
TEST_TRANSACTIONAL_BIN=1 TEST_USR_RO=0 install 'ID=opensuse-tumbleweed' lists
want_rc 1
want_err 'unrecognised distro (ID=opensuse-tumbleweed)'
want_no_err 'transactional-update'

silverblue='ID=fedora
VARIANT_ID=silverblue
VERSION_ID=44'
label="Fedora Silverblue validates Copr repo, installs 0644 root:root atomically, layers via rpm-ostree, skips daemon warning"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
  install "$silverblue" lists none no_systemd
want_rc 0
want_called 'curl https://copr.fedorainfracloud.org/coprs/archledger/irlume/repo/fedora-44/archledger-irlume-fedora-44.repo'
grep -q '^install -m 0644 -o root -g root ' "$work/log" \
  || fail "$label: did not install Copr repo with -m 0644 -o root -g root"
[ -f "$copr_dest" ] || fail "$label: Copr repo file was not installed to $copr_dest"
[ "$(stat -c '%a' "$copr_dest")" = "644" ] || fail "$label: Copr repo mode is $(stat -c '%a' "$copr_dest"), want 644"
grep -Fxq '[copr:copr.fedorainfracloud.org:archledger:irlume]' "$copr_dest" \
  || fail "$label: installed Copr repo missing canonical section"
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 irlume'
if grep -q '^dnf ' "$work/log"; then fail "$label: invoked dnf on Silverblue"; fi
if grep -q '^systemctl ' "$work/log"; then fail "$label: invoked systemctl on freshly staged rpm-ostree deployment"; fi
want_no_err 'not active'
want_err 'systemctl reboot'
want_err 'irlume-kcm'
want_err 'irlume-bitwarden-polkit'
want_err 'irlume tui'
want_no_block
want_no_download

label="Fedora CoreOS dotted VERSION_ID (44.20260401.3.0) normalizes cleanly to major release 44"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
  install 'ID=fedora
VARIANT_ID=coreos
VERSION_ID=44.20260401.3.0' lists none no_systemd
want_rc 0
want_called 'curl https://copr.fedorainfracloud.org/coprs/archledger/irlume/repo/fedora-44/archledger-irlume-fedora-44.repo'
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 irlume'
want_err 'systemctl reboot'
want_no_block
want_no_download

label="Fedora Atomic rejects malformed VERSION_ID tokens (44+, 44., 44..1) cleanly"
for bad_ostree_ver in '"44+"' '"44."' '"44..1"'; do
  TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
    install "ID=fedora
VERSION_ID=${bad_ostree_ver}" lists good no_systemd
  want_rc 1
  want_err 'not a Fedora release number'
  if grep -q '^curl ' "$work/log"; then fail "$label ($bad_ostree_ver): fetched despite invalid VERSION_ID"; fi
  want_block
  want_no_download
done

for ublue_id in bazzite bluefin aurora; do
  label="Universal Blue ($ublue_id) routes through rpm-ostree Copr lane without dnf"
  TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
    install "ID=${ublue_id}
ID_LIKE=fedora
VERSION_ID=44" lists none no_systemd
  want_rc 0
  want_called 'rpm-ostree install --idempotent --unchanged-exit-77 irlume'
  if grep -q '^dnf ' "$work/log"; then fail "$label: invoked dnf on $ublue_id"; fi
  want_err 'systemctl reboot'
  want_no_block
  want_no_download
done

for bad_repo in no_gpgcheck gpgcheck_zero http_baseurl http_gpgkey foreign_host \
  foreign_section wrong_section mirrorlist sslverify_off dup_gpgcheck path_traversal nul_byte \
  cont_gpgkey cont_baseurl; do
  label="Tampered/invalid Copr .repo ($bad_repo) aborts cleanly without writing /etc/yum.repos.d/"
  TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO="$bad_repo" TEST_RPM_OSTREE=ok \
    install "$silverblue" lists good no_systemd
  want_rc 1
  want_err 'downloaded Copr repository file failed validation'
  [ ! -e "$copr_dest" ] || fail "$label: wrote invalid Copr repo to $copr_dest"
  [ -z "$(ls -A "$work/root/etc/yum.repos.d")" ] || fail "$label: left files in /etc/yum.repos.d"
  if grep -q '^rpm-ostree ' "$work/log"; then fail "$label: invoked rpm-ostree after invalid .repo"; fi
  want_block
  want_no_download
done

label="Pre-existing symlink at Copr repo destination is refused without writing through symlink"
printf 'protected\n' > "$work/symlink-target"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid TEST_COPR_DEST_SYMLINK=1 \
  install "$silverblue" lists good no_systemd
want_rc 1
want_err 'refusing to overwrite symlink or directory'
[ "$(cat "$work/symlink-target")" = "protected" ] || fail "$label: wrote through destination symlink"
if grep -q '^rpm-ostree ' "$work/log"; then fail "$label: invoked rpm-ostree despite symlink refusal"; fi
want_block
want_no_download

label="Fedora Atomic Copr .repo outage reports Copr error directly without fetching GitHub release RPMs"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=outage TEST_RPM_OSTREE=ok \
  install "$silverblue" lists good no_systemd
want_rc 1
want_err 'could not fetch the signed Copr .repo file for fedora-44'
if grep -q 'SHA256SUMS' "$work/log"; then fail "$label: fetched GitHub SHA256SUMS on Fedora Atomic Copr outage"; fi
if grep -q '^dnf ' "$work/log"; then fail "$label: invoked dnf on rpm-ostree"; fi
want_block
want_no_download

label="Fedora Atomic rpm-ostree Copr install failure reports Copr error directly"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid TEST_RPM_OSTREE=copr_fail \
  install "$silverblue" lists good no_systemd
want_rc 1
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 irlume'
want_err 'rpm-ostree Copr install failed. Fedora Atomic releases ship through Copr'
if grep -q 'SHA256SUMS' "$work/log"; then fail "$label: fetched GitHub SHA256SUMS on rpm-ostree Copr failure"; fi
want_block
want_no_download

label="IRLUME_UPDATE=1 on layered rpm-ostree directs user to sudo rpm-ostree upgrade without fetching GitHub release RPMs"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_UPDATE=1 TEST_RPM_STATE=installed_older \
  TEST_OSTREE_JSON=layered TEST_RPM_OSTREE=ok install "$silverblue" lists good no_systemd
rm "$work/bin/irlume"
want_rc 1
want_err 'via an RPM (rpm-ostree).'
want_err 'Fedora Atomic updates ship through Copr, not GitHub release RPMs. Run: sudo rpm-ostree upgrade'
if grep -q '^curl ' "$work/log"; then fail "$label: fetched from GitHub on Fedora Atomic IRLUME_UPDATE=1"; fi
if grep -q '^rpm-ostree install ' "$work/log"; then fail "$label: ran rpm-ostree install during Fedora Atomic IRLUME_UPDATE=1"; fi
want_block
want_no_download

label="IRLUME_FORCE=1 refuses cleanly when irlume is baked into a bootc base image"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_FORCE=1 TEST_RPM_STATE=installed_same \
  TEST_OSTREE_JSON=baked_bootc TEST_RPM_OSTREE=ok install "$silverblue" lists good no_systemd
rm "$work/bin/irlume"
want_rc 1
want_err 'via a bootc base image.'
want_err 'irlume is baked into the bootc base image'
want_err 'sudo bootc upgrade'
want_err 'docs/user/IMMUTABLE.md'
[ ! -e "$copr_dest" ] || fail "$label: wrote Copr repo despite baked bootc refusal"
if grep -q '^rpm-ostree install ' "$work/log"; then fail "$label: ran rpm-ostree install on baked bootc image"; fi
want_block
want_no_download

label="IRLUME_UPDATE=1 refuses cleanly when irlume is baked into a bootc base image"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_UPDATE=1 TEST_RPM_STATE=installed_older \
  TEST_OSTREE_JSON=baked_bootc TEST_RPM_OSTREE=ok install "$silverblue" lists good no_systemd
rm "$work/bin/irlume"
want_rc 1
want_err 'irlume is baked into the bootc base image'
if grep -q '^curl ' "$work/log"; then fail "$label: downloaded release RPM before refusing baked image"; fi
if grep -q '^rpm-ostree install ' "$work/log"; then fail "$label: ran rpm-ostree install on baked bootc image"; fi
want_block
want_no_download

label="IRLUME_FORCE=1 fails closed when rpm-ostree status --json is malformed on installed ostree host"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_FORCE=1 TEST_RPM_STATE=installed_same \
  TEST_OSTREE_JSON=malformed TEST_RPM_OSTREE=ok install "$silverblue" lists good no_systemd
rm "$work/bin/irlume"
want_rc 1
want_err 'could not determine whether irlume is layered or baked'
if grep -q '^rpm-ostree install ' "$work/log"; then fail "$label: ran rpm-ostree install despite malformed status JSON"; fi
want_block
want_no_download

label="IRLUME_FORCE=1 on Copr-layered rpm-ostree handles exit 77 no-op without false reboot guidance"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_FORCE=1 TEST_RPM_STATE=installed_same \
  TEST_OSTREE_JSON=layered TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok install "$silverblue" lists none no_systemd
rm "$work/bin/irlume"
want_rc 0
want_err 'IRLUME_FORCE=1 set; reinstalling anyway.'
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 irlume'
want_err 'already requested in the current deployment'
want_err 'sudo rpm-ostree upgrade'
want_no_err 'systemctl reboot'
want_no_err 'staged in a new rpm-ostree deployment'
if grep -q 'SHA256SUMS' "$work/log"; then fail "$label: exit 77 triggered release-RPM fallback"; fi
want_no_block
want_no_download

label="IRLUME_FORCE=1 on local-RPM layered rpm-ostree migrates back to Copr atomically with --uninstall"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_FORCE=1 TEST_RPM_STATE=installed_older \
  TEST_OSTREE_JSON=layered_local TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok install "$silverblue" lists none no_systemd
rm "$work/bin/irlume"
want_rc 0
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 --uninstall irlume-0.98.0-1.fc44.x86_64 irlume'
want_err 'staged irlume from the signed Copr repo.'
want_err 'systemctl reboot'
ostree_status_calls="$(grep -c '^rpm-ostree status --json$' "$work/log" || true)"
[ "$ostree_status_calls" -eq 1 ] || fail "$label: called rpm-ostree status --json $ostree_status_calls times, want 1"
want_no_block
want_no_download

label="CentOS/RHEL bootc ostree host is refused cleanly without trying Fedora Copr or dnf"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro install 'ID=centos
ID_LIKE=rhel
VERSION_ID=10' lists good no_systemd
want_rc 1
want_err 'not Fedora-based; Copr builds Fedora chroots only'
if grep -qE '^(dnf|curl|rpm-ostree install) ' "$work/log"; then fail "$label: ran dnf/curl/rpm-ostree install on CentOS bootc"; fi
want_block
want_no_download

label="SteamOS (ID=steamos, ID_LIKE=arch) hits guard BEFORE Arch branch and never calls pacman/yay"
for steamos_release_pkg in 0 1; do
  TEST_RELEASE_PKG="$steamos_release_pkg" TEST_USR_RO=root_ro install 'ID=steamos
ID_LIKE=arch
VERSION_ID=3.6' lists good
  want_rc 1
  want_err 'SteamOS detected'
  want_err 'updates wipe /usr'
  want_err 'systemd-sysext'
  want_err 'docs/user/IMMUTABLE.md'
  if grep -qE '^(pacman|yay|paru) ' "$work/log"; then fail "$label (IRLUME_RELEASE_PKG=$steamos_release_pkg): invoked Arch package tool on SteamOS"; fi
  want_block
  want_no_download
done

label="SteamOS detected by /usr/bin/steamos-readonly even if ID=arch"
TEST_STEAMOS_BIN=1 TEST_RELEASE_PKG=1 install 'ID=arch' lists good
want_rc 1
want_err 'SteamOS detected'
if grep -qE '^(pacman|yay|paru) ' "$work/log"; then fail "$label: invoked Arch package tool when steamos-readonly present"; fi
want_block
want_no_download

label="SteamOS with IRLUME_UPDATE=1 still refuses pacman -U cleanly"
make_fake_irlume
TEST_UPDATE=1 install 'ID=steamos
ID_LIKE=arch' lists good
rm "$work/bin/irlume"
want_rc 1
want_err 'SteamOS detected'
if grep -qE '^(pacman -[^Q]|yay|paru|curl) ' "$work/log"; then fail "$label: invoked mutating pacman/yay/paru/curl on SteamOS IRLUME_UPDATE=1"; fi
want_block
want_no_download

for suse_id in opensuse-microos opensuse-aeon opensuse-kalpa aeon kalpa; do
  label="openSUSE transactional host ($suse_id) refuses mutable install upfront without dnf/zypper"
  TEST_USR_RO=root_ro install "ID=${suse_id}
ID_LIKE=\"opensuse suse\"" lists good
  want_rc 1
  want_err 'openSUSE MicroOS / Aeon / Kalpa detected'
  want_err 'No hosted openSUSE RPM repository exists'
  want_err 'transactional-update'
  want_err 'docs/user/IMMUTABLE.md'
  if grep -qE '^(dnf|zypper|rpm-ostree|curl) ' "$work/log"; then fail "$label: invoked dnf/zypper/curl on $suse_id"; fi
  want_block
  want_no_download
done

label="openSUSE transactional-update binary on read-only /usr hits transactional guard"
TEST_TRANSACTIONAL_BIN=1 TEST_USR_RO=usr_bind_ro install 'ID=opensuse-tumbleweed' lists good
want_rc 1
want_err 'openSUSE MicroOS / Aeon / Kalpa detected'
want_block
want_no_download

label="Vanilla OS (ID=vanilla, ID_LIKE=debian) refuses mutable apt-get install upfront"
TEST_USR_RO=root_ro install 'ID=vanilla
ID_LIKE=debian' lists good
want_rc 1
want_err 'Vanilla OS detected'
want_err 'abroot'
want_err 'systemd-sysext'
want_err 'docs/user/IMMUTABLE.md'
if grep -qE '^(apt-get|add-apt-repository|curl) ' "$work/log"; then fail "$label: invoked apt-get on Vanilla OS"; fi
want_block
want_no_download

label="abroot binary on read-only /usr hits Vanilla OS guard without calling apt-get"
TEST_ABROOT_BIN=1 TEST_USR_RO=usr_bind_ro install "$debian" lists good
want_rc 1
want_err 'Vanilla OS detected'
if grep -q '^apt-get ' "$work/log"; then fail "$label: invoked apt-get when abroot present on read-only /usr"; fi
want_block
want_no_download

for ro_mode in usr_bind_ro root_ro; do
  label="Generic read-only /usr ($ro_mode) refuses mutable install upfront with systemd-sysext guidance"
  TEST_USR_RO="$ro_mode" install 'ID=gnomeos
ID_LIKE=debian' lists good
  want_rc 1
  want_err 'Read-only /usr detected'
  want_err 'systemd-sysext'
  want_err 'docs/user/IMMUTABLE.md'
  if grep -qE '^(apt-get|dnf|pacman|curl) ' "$work/log"; then fail "$label: invoked mutable package manager on read-only /usr"; fi
  want_block
  want_no_download
done

# --- Audit regression coverage (Findings 1-20) ------------------------------

label="Non-x86_64 host is refused before sudo or download on fresh install and IRLUME_UPDATE=1"
mv "$work/bin/sudo" "$work/sudo"
TEST_UNAME_M=aarch64 install "$debian" lists good
mv "$work/sudo" "$work/bin/sudo"
want_rc 1
want_err "irlume ships x86-64 packages only; 'aarch64' is not supported yet."
if grep -qE '^(curl|apt-get|dnf|pacman) ' "$work/log"; then fail "$label (fresh): invoked tools on aarch64"; fi
want_block
want_no_download

make_fake_irlume
TEST_UNAME_M=aarch64 TEST_UPDATE=1 install "$debian" lists good
rm "$work/bin/irlume"
want_rc 1
want_err "irlume ships x86-64 packages only; 'aarch64' is not supported yet."
if grep -qE '^(curl|apt-get|dnf|pacman) ' "$work/log"; then fail "$label (update): downloaded or invoked tools on aarch64 IRLUME_UPDATE=1"; fi
want_block
want_no_download

label="fetch_publish removes partial download BEFORE writing completion record on failure (ENOSPC safety)"
probe_dir="$work/probe-partial-enospc"
mkdir "$probe_dir"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  sh "$work/lifecycle-probes.sh" partial_removed_before_publish '' 23 \
  > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
want_rc 23
[ "$(cat "$probe_dir/partial-at-publish" 2>/dev/null)" = removed ] \
  || fail "$label: partial download was still present when completion record published"

label="fetch_publish preserves partial download when fetch_keep=keep (uncertain child liveness)"
probe_dir="$work/probe-partial-keep"
mkdir "$probe_dir"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  sh "$work/lifecycle-probes.sh" partial_removed_before_publish keep 23 \
  > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
want_rc 23
[ "$(cat "$probe_dir/partial-at-publish" 2>/dev/null)" = present ] \
  || fail "$label: partial download was removed despite fetch_keep=keep"

label="Broken Debian package with newer installed version refuses downgrade cleanly"
TEST_DEB_STATE=half_configured_newer install "$debian" lists good
want_rc 1
want_err 'release .deb 0.99.0 is older than broken installed irlume 1.0.0 (install ok half-configured); refusing to downgrade.'
want_err 'sudo dpkg --configure -a && sudo apt-get install -f'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: downgraded newer broken Debian package"; fi
if grep -q '^apt-get purge ' "$work/log"; then fail "$label: purged newer broken Debian package"; fi
want_block
want_no_download

label="Fresh Arch install imports pinned PGP signing key before running yay"
TEST_YAY=ok TEST_GPG_HAS_KEY=0 install 'ID=arch' lists
want_ready
want_called "gpg --batch --list-keys $key_fp"
want_called 'gpg --batch --import'
want_called 'yay -S --noconfirm irlume'
want_called 'systemctl enable --now irlumed.socket irlumed.service'

label="Arch install refreshes pinned signing key quietly when already present"
TEST_YAY=ok TEST_GPG_HAS_KEY=1 install 'ID=arch' lists
want_ready
want_called "gpg --batch --list-keys $key_fp"
want_called 'gpg --batch --import'
want_no_err 'importing the pinned irlume signing key'
want_called 'yay -S --noconfirm irlume'

label="Arch install falls back to paru when yay is absent"
mv "$work/bin/yay" "$work/yay"
cp "$work/opt/paru" "$work/bin/paru"
TEST_PARU=ok TEST_GPG_HAS_KEY=0 install 'ID=arch' lists
rm -f "$work/bin/paru"
mv "$work/yay" "$work/bin/yay"
want_ready
want_called 'gpg --batch --import'
want_called 'paru -S --noconfirm irlume'
want_called 'systemctl enable --now irlumed.socket irlumed.service'

label="Arch install as root prints gpg key import + AUR/makepkg instructions without mutating"
TEST_UID=0 install 'ID=arch' lists
want_rc 0
want_err 'AUR builds cannot run as root.'
want_err "gpg --keyserver keyserver.ubuntu.com --recv-keys $key_fp"
want_err 'makepkg -si'
want_err 'Nothing was changed.'
if grep -qE '^(yay|paru|pacman|gpg) ' "$work/log"; then fail "$label: ran package or gpg command as root on Arch"; fi
want_no_block
want_no_download

label="Arch install without yay or paru prints gpg key import + makepkg instructions without mutating"
mv "$work/bin/yay" "$work/yay"
install 'ID=arch' lists
mv "$work/yay" "$work/bin/yay"
want_rc 0
want_err 'No AUR helper found. Run:'
want_err "gpg --keyserver keyserver.ubuntu.com --recv-keys $key_fp"
want_err 'makepkg -si'
want_err 'Nothing was changed.'
want_no_block
want_no_download

label="Arch IRLUME_UPDATE=1 over older irlume-git refuses before downloading"
make_fake_irlume
TEST_UPDATE=1 TEST_ARCH_STATE=installed_git_older install 'ID=arch' lists good
rm "$work/bin/irlume"
want_rc 1
want_err "conflicts with release package 'irlume'"
if grep -q '^curl ' "$work/log"; then fail "$label: downloaded release package before refusing irlume-git"; fi
if grep -q '^pacman -U ' "$work/log"; then fail "$label: ran pacman -U over irlume-git"; fi
want_block
want_no_download

label="OSTree JSON parser handles requested-local-fileoverride-packages as layered and migrates to Copr"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_FORCE=1 TEST_RPM_STATE=installed_older \
  TEST_OSTREE_JSON=layered_fileoverride TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
  install "$silverblue" lists none no_systemd
rm "$work/bin/irlume"
want_rc 0
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 --uninstall irlume-0.98.0-1.fc44.x86_64 irlume'
want_err 'staged irlume from the signed Copr repo.'
want_no_block
want_no_download

label="OSTree JSON parser treats inactive requested-packages on baked bootc image as baked_bootc"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_FORCE=1 TEST_RPM_STATE=installed_same \
  TEST_OSTREE_JSON=baked_bootc_inactive_req TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
  install "$silverblue" lists none no_systemd
rm "$work/bin/irlume"
want_rc 1
want_err 'via a bootc base image.'
want_err 'irlume is baked into the bootc base image'
want_err 'sudo bootc upgrade'
if grep -q '^rpm-ostree install ' "$work/log"; then fail "$label: layered over baked bootc image with inactive request"; fi
want_block
want_no_download

label="OSTree JSON parser detects bootc container via origin prefix when container-image-reference is absent"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_FORCE=1 TEST_RPM_STATE=installed_same \
  TEST_OSTREE_JSON=baked_bootc_origin TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
  install "$silverblue" lists none no_systemd
rm "$work/bin/irlume"
want_rc 1
want_err 'via a bootc base image.'
want_err 'irlume is baked into the bootc base image'
want_err 'sudo bootc upgrade'
want_block
want_no_download

label="OSTree JSON parser picks up pending staged local spec before reboot for --uninstall"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid \
  TEST_OSTREE_JSON=staged_local TEST_RPM_OSTREE=ok \
  install "$silverblue" lists none no_systemd
want_rc 0
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 --uninstall irlume-0.98.0-1.fc44.x86_64 irlume'
want_err 'staged irlume from the signed Copr repo.'
want_no_block
want_no_download

label="Fedora Rawhide Atomic (VERSION_ID=46, REDHAT_SUPPORT_PRODUCT_VERSION=rawhide) uses fedora-rawhide Copr URL"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
  install 'ID=fedora
VARIANT_ID=silverblue
VERSION_ID=46
REDHAT_SUPPORT_PRODUCT_VERSION=rawhide' lists none no_systemd
want_rc 0
want_called 'curl https://copr.fedorainfracloud.org/coprs/archledger/irlume/repo/fedora-rawhide/archledger-irlume-fedora-rawhide.repo'
if grep -q 'fedora-46' "$work/log"; then fail "$label: requested non-existent fedora-46 Copr repo on Rawhide"; fi
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 irlume'
want_no_block
want_no_download

label="Failed sudo authentication stops immediately on Ubuntu and Fedora without claiming repo outage or downloading"
TEST_SUDO_FAIL=1 install "$ubuntu" lists good
want_rc 1
want_err 'sudo authentication failed; refusing to continue.'
want_no_err 'PPA path unavailable'
if grep -q 'SHA256SUMS' "$work/log"; then fail "$label (Ubuntu): downloaded release after sudo failure"; fi
want_block
want_no_download

TEST_SUDO_FAIL=1 install "$fedora" lists good
want_rc 1
want_err 'sudo authentication failed; refusing to continue.'
want_no_err 'Copr install failed'
if grep -q '^dnf ' "$work/log"; then fail "$label (Fedora): ran dnf after sudo failure"; fi
want_block
want_no_download

label="Ubuntu add-apt-repository failure surfaces stderr instead of hiding it"
TEST_ADD_APT_REPO=fail install "$ubuntu" lists good
want_ready
want_err 'E: add-apt-repository visible error'
want_err 'PPA path unavailable'

label="RHEL, CentOS Stream, Rocky, and AlmaLinux (even with ID_LIKE=fedora) are rejected upfront"
for el_os in \
  'ID=rhel
VERSION_ID="10.0"' \
  'ID=centos
ID_LIKE="rhel fedora"
VERSION_ID="10"' \
  'ID=rocky
ID_LIKE="rhel centos fedora"
VERSION_ID="10.0"' \
  'ID=almalinux
ID_LIKE="rhel centos fedora"
VERSION_ID="10.0"' \
  'ID=ol
ID_LIKE="fedora"
VERSION_ID="9.4"'; do
  install "$el_os" lists good
  want_rc 1
  want_err 'RHEL/CentOS/Rocky/AlmaLinux'
  want_err 'Copr builds Fedora chroots only'
  if grep -qE '^(dnf|curl) ' "$work/log"; then fail "$label: ran dnf or curl on EL distro"; fi
  want_block
  want_no_download
done

label="bootc host without rpm-ostree refuses cleanly on fresh install and IRLUME_UPDATE=1"
mv "$work/bin/rpm-ostree" "$work/rpm-ostree"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro install "$silverblue" lists none no_systemd
want_rc 1
want_err 'bootc host without rpm-ostree detected; bake irlume into your bootc Containerfile'
want_block
want_no_download

make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_UPDATE=1 install "$silverblue" lists none no_systemd
rm "$work/bin/irlume"
mv "$work/rpm-ostree" "$work/bin/rpm-ostree"
want_rc 1
want_err 'bootc/ostree host without rpm-ostree; update via'
want_err 'sudo bootc upgrade'
want_block
want_no_download

label="Stateless host with only /usr/lib/os-release (no /etc/os-release) installs cleanly"
TEST_OS_RELEASE_LOCATION=usr install "$debian" lists good
want_ready
want_called 'systemctl enable --now irlumed.socket irlumed.service'
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

label="Non-OSTree read-only immutable hosts print guidance without requiring sudo"
mv "$work/bin/sudo" "$work/sudo"
for ro_case in \
  'ID=steamos|SteamOS detected|root_ro' \
  'ID=opensuse-microos|openSUSE MicroOS / Aeon / Kalpa detected|root_ro' \
  'ID=vanilla|Vanilla OS detected|root_ro' \
  'ID=gnomeos|Read-only /usr detected|usr_bind_ro'; do
  ro_os="${ro_case%%|*}"
  rest="${ro_case#*|}"
  ro_msg="${rest%%|*}"
  ro_mnt="${rest#*|}"
  TEST_USR_RO="$ro_mnt" install "$ro_os" lists
  want_rc 1
  want_err "$ro_msg"
  want_no_err 'need root: install sudo'
  want_block
  want_no_download
done
mv "$work/sudo" "$work/bin/sudo"

label="IRLUME_INSECURE_NO_SIG=1 skips GPG signature check with warning while still enforcing SHA-256"
TEST_INSECURE_NO_SIG=1 install "$debian" lists no_sig
want_ready
want_err 'IRLUME_INSECURE_NO_SIG=1 set: skipping GPG signature verification'
if grep -q '^gpg ' "$work/log"; then fail "$label: ran gpg despite IRLUME_INSECURE_NO_SIG=1"; fi
want_called 'apt-get read the verified irlume_0.99.0_amd64.deb'

TEST_INSECURE_NO_SIG=1 install "$debian" lists bad_sum
want_rc 1
want_err 'CHECKSUM MISMATCH on irlume_0.99.0_amd64.deb; refusing to install.'
want_err 'Do not override verification or install the download by hand;'
want_no_err 'The machine side is ready.'
want_block 2
want_no_download

label="Release curl invocations include connect and max/stall timeout flags"
TEST_LOG_CURL_ARGS=1 install "$debian" lists good
want_ready
grep -q '^curl-args .*--connect-timeout 15 --max-time 60 .*SHA256SUMS ' "$work/log" \
  || fail "$label: SHA256SUMS curl missing --connect-timeout 15 --max-time 60"
grep -q '^curl-args .*--connect-timeout 15 --max-time 60 .*SHA256SUMS\.asc ' "$work/log" \
  || fail "$label: SHA256SUMS.asc curl missing --connect-timeout 15 --max-time 60"
grep -q '^curl-args .*--connect-timeout 15 --speed-limit 1024 --speed-time 60 .*irlume_0\.99\.0_amd64\.deb ' "$work/log" \
  || fail "$label: asset curl missing --connect-timeout 15 --speed-limit 1024 --speed-time 60"

label="ppa_serves handles missing TMPDIR cleanly without invoking curl -o empty"
install "$ubuntu" lists none active ok "$work/missing"
want_ready
want_err 'could not create a temporary file to check the Ubuntu PPA.'
want_called 'add-apt-repository -y ppa:archledger/irlume'
if grep -q 'Packages\.gz' "$work/log"; then fail "$label: invoked curl for PPA after mktemp failed"; fi
if grep -q 'curl refused' "$work/log"; then fail "$label: passed empty -o to curl"; fi
[ ! -e "$work/missing" ] || fail "$label: created $work/missing"

mv "$work/bin/add-apt-repository" "$work/add-apt-repository"
install "$ubuntu" lists none active ok "$work/missing"
mv "$work/add-apt-repository" "$work/bin/add-apt-repository"
want_rc 1
want_err 'could not create a temporary file to check the Ubuntu PPA.'
want_err 'could not create a temporary directory for the download.'
if grep -q 'Packages\.gz\|curl refused' "$work/log"; then fail "$label (fallback): invoked curl with missing TMPDIR"; fi
[ ! -e "$work/missing" ] || fail "$label (fallback): created $work/missing"
want_block

label="Debian held broken state refuses automatic modification and downgrade"
TEST_DEB_STATE=hold_half_configured install "$debian" lists good
want_rc 1
want_err 'is held by apt/dpkg (hold ok half-configured); refusing automatic change to 0.99.0. Unhold it first with: sudo apt-mark unhold irlume'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: overwrote held broken Debian package"; fi
want_block
want_no_download

label="Debian triggers-pending newer package refuses downgrade cleanly"
TEST_DEB_STATE=triggers_pending_newer install "$debian" lists good
want_rc 1
want_err 'release .deb 0.99.0 is older than broken installed irlume 1.0.0 (install ok triggers-pending); refusing to downgrade.'
if grep -q '^apt-get install ' "$work/log"; then fail "$label: downgraded triggers-pending Debian package"; fi
want_block
want_no_download

label="OSTree JSON parser handles >60 KiB OCI ostree.manifest payload linearly without stalling"
make_fake_irlume
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_FORCE=1 TEST_RPM_STATE=installed_same \
  TEST_OSTREE_JSON=large_oci_manifest TEST_COPR_REPO=valid TEST_RPM_OSTREE=ok \
  install "$silverblue" lists none no_systemd
rm "$work/bin/irlume"
want_rc 1
want_err 'via a bootc base image.'
want_err 'irlume is baked into the bootc base image'
[ "$elapsed" -lt 5 ] || fail "$label: parsing >60 KiB ostree.manifest took ${elapsed}s (quadratic regression?)"
want_block
want_no_download

label="OSTree JSON parser finds non-booted staged deployment even when booted deployment is index 0"
TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_COPR_REPO=valid \
  TEST_OSTREE_JSON=booted_first_staged_second TEST_RPM_OSTREE=ok \
  install "$silverblue" lists none no_systemd
want_rc 0
want_called 'rpm-ostree install --idempotent --unchanged-exit-77 --uninstall irlume-0.98.0-1.fc44.x86_64 irlume'
want_err 'staged irlume from the signed Copr repo.'
want_no_block
want_no_download

label="Relative TMPDIR resolves cleanly even when CDPATH is exported"
mkdir -p "$work/reltmp-cdpath"
if ! (
  cd "$work"
  TEST_CDPATH=".:$work" TEST_RELEASE_PKG=1 TEST_LC_ALL=fr_FR.UTF-8 TEST_ARCH_STATE=missing \
    install 'ID=arch' lists good active ok reltmp-cdpath
  [ "$rc" = 0 ] && [ "$failed" = 0 ]
); then
  fail "$label: installation failed with relative TMPDIR and exported CDPATH"
fi
grep -q '^pacman -U --noconfirm /.*/reltmp-cdpath/.*/irlume-0.99.0-1-x86_64.pkg.tar.zst$' "$work/log" \
  || fail "$label: CDPATH corrupted mktemp_abs_dir path"
[ -z "$(ls -A "$work/reltmp-cdpath")" ] || fail "$label: reltmp-cdpath not cleaned up"

label="IRLUME_UPDATE=1 on local-RPM layered rpm-ostree directs user to IRLUME_FORCE=1 Copr migration"
for local_json in layered_local layered_fileoverride; do
  make_fake_irlume
  TEST_OSTREE=1 TEST_USR_RO=usr_bind_ro TEST_UPDATE=1 TEST_RPM_STATE=installed_older \
    TEST_OSTREE_JSON="$local_json" TEST_RPM_OSTREE=ok install "$silverblue" lists good no_systemd
  rm "$work/bin/irlume"
  want_rc 1
  want_err 'Migrate your layered local RPM to Copr with: IRLUME_FORCE=1 sh install.sh'
  if grep -q '^curl ' "$work/log"; then fail "$label ($local_json): fetched from GitHub"; fi
  want_block
  want_no_download
done

label="Nobara (ID=nobara, ID_LIKE='rhel centos fedora') routes to Fedora Copr with explicit fedora chroot"
TEST_DNF=ok install 'ID=nobara
ID_LIKE="rhel centos fedora"
VERSION_ID=40' lists
want_ready
want_called 'dnf -y copr enable archledger/irlume fedora-40-x86_64'
if grep -qxF 'dnf -y copr enable archledger/irlume' "$work/log"; then
  fail "$label: also called bare dnf copr enable without chroot"
fi
want_called 'dnf -y install irlume'
want_no_err 'RHEL/CentOS/Rocky/AlmaLinux'

label="Fedora derivative Copr failure propagates cleanly without falling through to bare copr enable"
TEST_DNF=fail install 'ID=nobara
ID_LIKE="rhel centos fedora"
VERSION_ID=40' lists
want_rc 1
want_called 'dnf -y copr enable archledger/irlume fedora-40-x86_64'
if grep -qxF 'dnf -y copr enable archledger/irlume' "$work/log"; then
  fail "$label: fell through to bare dnf copr enable after explicit chroot failed"
fi
want_block

label="Ultramarine (ID=ultramarine, ID_LIKE=fedora) passes explicit fedora chroot to dnf copr enable"
TEST_DNF=ok install 'ID=ultramarine
ID_LIKE="fedora"
VERSION_ID=44' lists
want_ready
want_called 'dnf -y copr enable archledger/irlume fedora-44-x86_64'
if grep -qxF 'dnf -y copr enable archledger/irlume' "$work/log"; then
  fail "$label: also called bare dnf copr enable"
fi
want_called 'dnf -y install irlume'

label="Fedora derivative on Rawhide passes explicit fedora-rawhide-x86_64 chroot to dnf copr enable"
TEST_DNF=ok install 'ID=ultramarine
ID_LIKE="fedora"
VERSION_ID=46
REDHAT_SUPPORT_PRODUCT_VERSION=rawhide' lists
want_ready
want_called 'dnf -y copr enable archledger/irlume fedora-rawhide-x86_64'
if grep -qxF 'dnf -y copr enable archledger/irlume' "$work/log"; then
  fail "$label: also called bare dnf copr enable on Rawhide derivative"
fi

label="Fedora derivative with missing or malformed VERSION_ID falls back to bare dnf copr enable"
for bad_ver in '' '44+'; do
  TEST_DNF=ok install "ID=ultramarine
ID_LIKE=fedora
VERSION_ID=\"$bad_ver\"" lists
  want_ready
  want_called 'dnf -y copr enable archledger/irlume'
  if grep -q '^dnf -y copr enable archledger/irlume fedora-' "$work/log"; then
    fail "$label (VERSION_ID='$bad_ver'): passed malformed explicit chroot"
  fi
done

label="fetch_run exits directly after wait so ENOSPC cleans partial download without calling job_capture"
probe_dir="$work/probe-fetch-run-enospc"
mkdir "$probe_dir"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  sh "$work/lifecycle-probes.sh" fetch_run_enospc \
  > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
if [ "$rc" -ne 0 ]; then
  fail "$label: $(cat "$work/probe-stderr")"
fi

label="fetch_sums stops throwaway gpg-agent via gpgconf --kill all across pass, bad_sig, no_import, and degrades cleanly without gpgconf"
TEST_LOG_GPGCONF=1 install "$debian" lists good
want_ready
grep -Eq "^gpgconf --kill all GNUPGHOME=${work}/tmp/[^/]+/gnupg\$" "$work/log" \
  || fail "$label (pass): gpgconf --kill all was not called for throwaway GNUPGHOME"
if grep -q '^gpgconf .* GNUPGHOME=$' "$work/log"; then
  fail "$label (pass): invoked gpgconf with empty GNUPGHOME"
fi

TEST_LOG_GPGCONF=1 install "$debian" lists bad_sig
want_rc 1
grep -Eq "^gpgconf --kill all GNUPGHOME=${work}/tmp/[^/]+/gnupg\$" "$work/log" \
  || fail "$label (bad_sig): gpgconf --kill all was not called on verification failure"
want_no_download

TEST_LOG_GPGCONF=1 install "$debian" lists no_import
want_rc 1
grep -Eq "^gpgconf --kill all GNUPGHOME=${work}/tmp/[^/]+/gnupg\$" "$work/log" \
  || fail "$label (no_import): gpgconf --kill all was not called on import failure"
want_no_download

TEST_LOG_GPGCONF=1 TEST_INSECURE_NO_SIG=1 install "$debian" lists good
want_ready
if grep -q '^gpgconf ' "$work/log"; then
  fail "$label (insecure_no_sig): invoked gpgconf when no throwaway GNUPGHOME was created"
fi

mv "$work/bin/gpgconf" "$work/gpgconf.disabled"
install "$debian" lists good
mv "$work/gpgconf.disabled" "$work/bin/gpgconf"
want_ready

label="Passwordless sudo (sudo -n true succeeds while sudo -v fails under verifypw=all) proceeds without prompting"
TEST_SUDO_NOPASSWD=1 TEST_SUDO_FAIL=1 install "$ubuntu" lists
want_ready
want_called 'sudo -n true'
if grep -qxF 'sudo -v' "$work/log"; then fail "$label: called sudo -v after sudo -n true succeeded"; fi
want_called 'add-apt-repository -y ppa:archledger/irlume'

label="fetch_wait handles malformed non-numeric completion record conservatively without aborting dash"
probe_dir="$work/probe-malformed-rc"
mkdir "$probe_dir"
rc=0
env --default-signal=HUP,INT,TERM -i PATH="$work/bin" TEST_PROBE_DIR="$probe_dir" \
  sh "$work/lifecycle-probes.sh" malformed_rc_record \
  > "$work/probe-stdout" 2> "$work/probe-stderr" || rc=$?
if [ "$rc" -ne 0 ]; then
  fail "$label: $(cat "$work/probe-stderr")"
fi

[ "$failed" = 0 ] || exit 1
echo "test-install-script: every channel choice and message held (sh is $(readlink -f "$work/bin/sh"))"

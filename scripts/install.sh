#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# irlume one-step installer.
#
#   curl -fsSL https://raw.githubusercontent.com/archledger/irlume/main/scripts/install.sh | sh
#
# What it does, by distro:
#   Fedora / RHEL family : enable the signed Copr repo, then dnf install irlume.
#                           Copr is the primary Fedora lane. The release-RPM
#                           fallback exists for a Copr outage and installs
#                           only when the release carries RPMs; the last
#                           release RPMs were v0.11.1's fc43/fc44 x86_64
#                           builds.
#   Fedora Atomic / UBlue : validate and install the signed Copr .repo into
#                           /etc/yum.repos.d/, then rpm-ostree install
#                           --idempotent irlume (or verified release RPM on
#                           Copr outage, no-downgrade). Refuses layering over
#                           a bootc/ostree base image that already bakes irlume.
#   NixOS                 : prints declarative nixosModules.irlume flake
#                           instructions without mutating the system.
#   SteamOS / openSUSE    : detected upfront before mutable package managers;
#     Atomic / Vanilla OS   refuses destructive /usr writes and prints
#     / read-only /usr      systemd-sysext / transactional-update / abroot
#                           guidance instead.
#   Ubuntu                : where the PPA serves this release (the current LTS),
#                           add it, then apt install irlume. Elsewhere, or when
#                           it is down, the verified universal .deb.
#   Debian / Ubuntu deriv : download the universal .deb from the latest GitHub
#                           release, verify it, then install.
#   Arch                  : install from the AUR (yay/paru when present;
#                           otherwise prints the makepkg steps and stops).
#                           IRLUME_RELEASE_PKG=1 opts into the verified release
#                           .pkg.tar.zst instead (pacman -U, no-downgrade).
#
# Channel fallbacks never DOWNGRADE: a release package is installed only when
# it is strictly newer than what is installed (dnf upgrade / apt / vercmp
# semantics), so a distro lane coming back online never flip-flops with the
# release lane. Already installed and the lane is down for a security update?
#   IRLUME_UPDATE=1 sh scripts/install.sh   (below) pulls the newest verified
#   release package for your distro, or reports "already current".
#
# Integrity:
#   - The repo paths (Fedora Copr, Ubuntu PPA) are cryptographically verified by
#     dnf / apt against their signing keys.
#   - The release-asset paths verify a SHA256 checksum from the release's
#     SHA256SUMS and ABORT on any mismatch. Every release also publishes a
#     GPG signature (SHA256SUMS.asc): this script verifies it against the pinned
#     irlume signing key before trusting the checksums, and refuses to install
#     when the signature is missing or does not verify.
#
# Safety:
#   - The whole script is wrapped in main() and only runs once fully downloaded,
#     so a truncated download cannot execute a half-command.
#   - It installs a package only. It wires NOTHING into your login; face auth
#     changes only when you later run `irlume login enable`.
#   - It stops without changing anything if irlume is already installed.
#
# Read it before running it:
#   curl -fsSL https://raw.githubusercontent.com/archledger/irlume/main/scripts/install.sh -o install.sh
#   less install.sh && sh install.sh
set -eu

REPO="archledger/irlume"
RELEASE_BASE="https://github.com/${REPO}/releases/latest/download"
OSTREE_BOOTED="/run/ostree-booted"
YUM_REPOS_DIR="/etc/yum.repos.d"
MOUNTINFO_PATH="/proc/self/mountinfo"
STEAMOS_READONLY_BIN="/usr/bin/steamos-readonly"
TRANSACTIONAL_UPDATE_SBIN="/usr/sbin/transactional-update"
TRANSACTIONAL_UPDATE_BIN="/usr/bin/transactional-update"
ABROOT_BIN="/usr/bin/abroot"
ABROOT_SBIN="/usr/sbin/abroot"
COPR_REPO_ID="copr:copr.fedorainfracloud.org:archledger:irlume"
COPR_REPO_FILE="_copr:copr.fedorainfracloud.org:archledger:irlume.repo"
# The irlume release signing key (also signs the git tags). Pinned here, full
# key included, so a compromised release cannot swap the checksums without also
# forging a signature from this exact key. Embedding the key (instead of a
# keyserver fetch) keeps verification working offline-of-keyservers and never
# touches the user's own keyring: it is imported into a throwaway GNUPGHOME.
KEY_FP="F35053398E3C80FE20891B82C10B8492BD7F30C6"
KEY_ASC='-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEakb95BYJKwYBBAHaRw8BAQdAdjfw/0t9/UGFY1GvBHAyZAhz7IHF03DhtA2S
UYW/UbO0JGFyY2hsZWRnZXIgPGFyY2hsZWRnZXIyMzZAZ21haWwuY29tPoiZBBMW
CgBBFiEE81BTOY48gP4giRuCwQuEkr1/MMYFAmpG/eQCGwMFCQPCZwAFCwkIBwIC
IgIGFQoJCAsCBBYCAwECHgcCF4AACgkQwQuEkr1/MMbFLwD/dg3YhbBk4SFKVTeh
OVaN4hHNC2WQGSEIxmgWcw+bvokBAKprgT0zy7fyVzO3Za4V8BGaSWypCWCLA4Uv
PLCYfTcC
=PsGk
-----END PGP PUBLIC KEY BLOCK-----'

say()  { printf '\033[1;34m[irlume]\033[0m %s\n' "$1" >&2; }
warn() { printf '\033[1;33m[irlume]\033[0m %s\n' "$1" >&2; }
die()  { printf '\033[1;31m[irlume]\033[0m %s\n' "$1" >&2; exit 1; }

# Where to report a problem: the six lines of WHERE_TO_REPORT in
# crates/irlume-cli/src/where_to_report.rs, whose test compares this copy and
# the package scripts' (packaging/arch/irlume.install,
# packaging/debian/postinstall.sh, packaging/ppa/debian/postinst) with it.
report_block() {
  warn ""
  warn "Security problem (a photo, video, mask or another person got in,"
  warn "face sign-in worked without your face, or face data was exposed),"
  warn "or not sure? Never post it publicly. Report it privately:"
  warn "https://github.com/archledger/irlume/security/advisories/new"
  warn "or the e-mail address in SECURITY.md."
  warn "Anything else: https://github.com/archledger/irlume/issues/new/choose"
  warn "Your own words are fine; paste the lines above, not the sudo prompt."
}

# A failed verification. It names the private route itself: it runs inside
# fetch_verified's subshell, where main()'s EXIT trap does not run.
die_verify() {
  printf '\033[1;31m[irlume]\033[0m %s\n' "$1" >&2
  printf '\033[1;31m[irlume]\033[0m %s\n' "Do not override verification or install the download by hand;" >&2
  printf '\033[1;31m[irlume]\033[0m %s\n' "report it privately:" >&2
  printf '\033[1;31m[irlume]\033[0m %s\n' "https://github.com/archledger/irlume/security/advisories/new" >&2
  exit 1
}

# main()'s EXIT trap. Every exit that is not 0 (a die, a command that fails
# under set -e, or a package command that fails, with its own status) ends
# here and says where to report a problem; an exit 0 adds nothing. A release
# package the release lane downloaded and did not install (its version did
# not parse, or the package command failed) is removed first: download_dir
# when it is held, or pkg_dir when no package job is outstanding. A running
# or suspended job keeps the verified package to read. After ordinary cleanup
# pkg_dir is empty so a recreated directory at the old path is never removed.
# The exit status is kept.
# Capture the sole direct job in the current shell, then a completion marker.
# Query and write failures are independently unknown: neither a failed query
# nor Bash returning zero after a failed jobs write may become a no-job report.
# Parent-shell redirection is required: a command-substitution subshell cannot
# see Dash's job table.
job_capture() {
  job_path="$1"
  : > "$job_path" 2>/dev/null || return 1
  LC_ALL=C jobs -l >> "$job_path" 2>/dev/null || return 1
  printf '%s\n' 'irlume-job-state-version-1' >> "$job_path" 2>/dev/null || return 1
  [ -s "$job_path" ]
}

# A valid report is either the marker alone (no job) or one state line followed
# by the marker. Empty output is never accepted as a report. Parse both Dash's
# separated job marker and Bash's attached one; malformed layouts are unknown.
job_report_state() {
  awk -v marker='irlume-job-state-version-1' \
    'NR == 1 {
      if ($0 == marker) { no_job = 1; next }
      seen_job = 1
      if ($1 ~ /^\[[0-9]+\][+-]$/ && $2 ~ /^[0-9]+$/) state = $3
      else if ($1 ~ /^\[[0-9]+\]$/ && $2 ~ /^[+-]$/ && $3 ~ /^[0-9]+$/) state = $4
      else state = "unknown"
      next
    }
    $0 == marker { markers++; next }
    { invalid = 1 }
    END {
      if (no_job && NR == 1 && !markers && !invalid) printf ""
      else if (seen_job && NR == 2 && markers == 1 && !invalid) print state
      else print "unknown"
    }' "$1" 2>/dev/null
}

package_job_outstanding() {
  # Only the validated marker alone or Done proves no outstanding job. A failed
  # or malformed report, including an I/O failure Bash does not return, keeps
  # the package conservatively rather than deleting it under a live manager.
  job_capture "$job_report" || return 0
  job_state="$(job_report_state "$job_report")" || job_state="unknown"
  case "$job_state" in
    ''|Done*) return 1 ;;
    *) return 0 ;;
  esac
}
on_exit() {
  rc=$?
  trap - EXIT
  if [ -n "${fetch_done:-}" ]; then
    # A completion record precedes the first normal reap. Before it exists,
    # only a reported live/stopped current child can be signalled. Completed
    # or unclear states never select a numeric PID for termination.
    trap '' HUP INT TERM
    fetch_keep="${fetch_keep:--}"
    fetch_cancel_waited=0
    if [ ! -f "$fetch_done" ] && ! fetch_cancel "$fetch_done" "$fetch_job_report"; then
      fetch_keep="keep"
    else
      wait 2>/dev/null || true
      fetch_cancel_waited=1
    fi
    # Cancellation can make the worker publish after this trap began. Honor
    # the record's disposition too: keep means an inner state was unknown and
    # a download may still be active even though the publisher itself exited.
    fetch_honor_disposition "$fetch_done"
    if [ "${fetch_keep:-}" = keep ] && [ "$fetch_cancel_waited" = 1 ] && \
       [ -f "$fetch_done" ] && [ -f "${download_dir}/.command-complete" ]; then
      # Both publishing shells were waited. A raw downloader may still need
      # the directory, but no shell remains to recreate these report files.
      rm -f "$fetch_done" "$fetch_done.part" "$fetch_job_report" \
        "${download_dir}/.command-complete" "${download_dir}/.command-complete.part" \
        "${download_dir}/.command-jobs" "${download_dir}/.command-child-jobs" || true
    fi
    fetch_done=""
  fi
  if [ -n "${download_dir:-}" ] && [ "${fetch_keep:-}" != keep ]; then
    rm -f "${download_dir}/.fetch-complete" "${download_dir}/.fetch-complete.part" \
      "${download_dir}/.fetch-jobs" "${download_dir}/.command-complete" \
      "${download_dir}/.command-complete.part" "${download_dir}/.command-jobs" \
      "${download_dir}/.command-child-jobs" || true
    rm -rf "$download_dir" || true
  elif [ -n "${pkg_dir:-}" ]; then
    if [ -z "${job_report:-}" ] || ! package_job_outstanding; then
      rm -rf "$pkg_dir" || true
    fi
  fi
  if [ -n "${job_report:-}" ]; then rm -f "$job_report" || true; fi
  if [ -n "${ppa_index:-}" ]; then rm -f "$ppa_index" || true; ppa_index=""; fi
  if [ -n "${copr_stage:-}" ]; then
    if [ -n "${SUDO:-}" ]; then
      "$SUDO" -n rm -f "$copr_stage" >/dev/null 2>&1 || rm -f "$copr_stage" >/dev/null 2>&1 || true
    else
      rm -f "$copr_stage" >/dev/null 2>&1 || true
    fi
    copr_stage=""
  fi
  if [ -n "${copr_tmp:-}" ]; then rm -rf "$copr_tmp" || true; copr_tmp=""; fi
  if [ "$rc" -ne 0 ]; then report_block || true; fi
  exit "$rc"
}

need() { command -v "$1" >/dev/null 2>&1 || die "this installer needs '$1' but it is not on PATH."; }

# Name the channel an existing irlume was installed through, for the guard
# message. $1 is the resolved binary path.
install_channel() {
  if [ -e "$OSTREE_BOOTED" ] && rpm_installed; then
    case "$(ostree_irlume_state)" in
      baked_bootc) echo "a bootc base image" ;;
      baked_ostree) echo "an ostree base image" ;;
      *) echo "an RPM (rpm-ostree)" ;;
    esac
  elif command -v rpm >/dev/null 2>&1 && rpm -q irlume >/dev/null 2>&1; then
    echo "an RPM (dnf / Fedora Copr)"
  elif command -v dpkg-query >/dev/null 2>&1 && [ -n "$(deb_version_installed)" ]; then
    echo "a .deb (apt / PPA)"
  elif command -v pacman >/dev/null 2>&1 && LC_ALL=C pacman -Q irlume >/dev/null 2>&1; then
    echo "a pacman package"
  else
    echo "a manual install ($1)"
  fi
}

# Check whether /usr is mounted read-only by inspecting /proc/self/mountinfo
# (matching the most specific mount covering /usr, namely /usr over /).
usr_is_read_only() {
  [ -r "$MOUNTINFO_PATH" ] || return 1
  awk '
    BEGIN {
      best_len = 0
      best_ro = 0
    }
    function has_ro(opts,    n, a, idx) {
      n = split(opts, a, ",")
      for (idx = 1; idx <= n; idx++) {
        if (a[idx] == "ro") return 1
      }
      return 0
    }
    {
      mp = $5
      if (mp == "/" || mp == "/usr") {
        sep = 0
        for (i = 7; i <= NF; i++) {
          if ($i == "-") { sep = i; break }
        }
        if (sep == 0 || sep + 3 > NF) next
        len = length(mp)
        if (len >= best_len) {
          best_len = len
          best_ro = (has_ro($6) || has_ro($(sep + 3))) ? 1 : 0
        }
      }
    }
    END { exit (best_len > 0 && best_ro == 1) ? 0 : 1 }
  ' "$MOUNTINFO_PATH"
}

# Classify immutable host families in deterministic priority order (zero false
# positives on mutable hosts even when bootc/flatpak/nix tools are installed).
# Expects ID from /etc/os-release to be loaded. Prints the kind or empty string.
detect_immutable_kind() {
  if [ "${ID:-}" = "nixos" ]; then
    printf 'nixos\n'
    return 0
  fi
  if [ -e "$OSTREE_BOOTED" ]; then
    printf 'ostree\n'
    return 0
  fi
  if [ "${ID:-}" = "steamos" ] || [ -e "$STEAMOS_READONLY_BIN" ] || command -v steamos-readonly >/dev/null 2>&1; then
    printf 'steamos\n'
    return 0
  fi
  case "${ID:-}" in
    opensuse-microos|opensuse-aeon|opensuse-kalpa|aeon|kalpa)
      printf 'transactional\n'
      return 0
      ;;
  esac
  usr_ro=0
  if usr_is_read_only; then
    usr_ro=1
  fi
  if [ "$usr_ro" -eq 1 ]; then
    if [ -e "$TRANSACTIONAL_UPDATE_SBIN" ] || [ -e "$TRANSACTIONAL_UPDATE_BIN" ] \
       || command -v transactional-update >/dev/null 2>&1; then
      printf 'transactional\n'
      return 0
    fi
  fi
  if [ "${ID:-}" = "vanilla" ]; then
    printf 'abroot\n'
    return 0
  fi
  if [ "$usr_ro" -eq 1 ]; then
    if [ -e "$ABROOT_BIN" ] || [ -e "$ABROOT_SBIN" ] || command -v abroot >/dev/null 2>&1; then
      printf 'abroot\n'
      return 0
    fi
    printf 'readonly-usr\n'
    return 0
  fi
  printf '\n'
}

# Normalize a Fedora Atomic/CoreOS VERSION_ID (digits or dot-separated numeric
# components such as 44 or 42.20250401.3.0) to its leading major release number.
fedora_ostree_major_version() {
  case "$1" in
    ''|.*|*.|*..*|*[!0-9.]*) return 1 ;;
  esac
  printf '%s\n' "${1%%.*}"
}

# Inspect the booted deployment in `rpm-ostree status --json` for irlume specs.
# Mode $1:
#   state       -> prints layered, baked_bootc, baked_ostree, or unknown
#   specs       -> prints booted irlume spec(s) from requested-packages and
#                  requested-local-packages (one per line, ignoring subpackages)
#   local_specs -> prints booted irlume spec(s) from requested-local-packages only
ostree_booted_irlume_info() {
  query_mode="$1"
  if ! command -v rpm-ostree >/dev/null 2>&1; then
    if [ "$query_mode" = "state" ]; then
      if command -v bootc >/dev/null 2>&1; then
        printf 'baked_bootc\n'
      else
        printf 'baked_ostree\n'
      fi
    fi
    return 0
  fi
  ostree_json="$(rpm-ostree status --json 2>/dev/null)" || {
    [ "$query_mode" != "state" ] || printf 'unknown\n'
    return 0
  }
  printf '%s\n' "$ostree_json" | OSTREE_QUERY_MODE="$query_mode" awk '
    BEGIN {
      buf = ""
      mode = ENVIRON["OSTREE_QUERY_MODE"]
    }
    function is_irlume_spec(v) {
      return (v == "irlume" || v == "irlume.x86_64" || v ~ /^irlume-[0-9][A-Za-z0-9._:+~^-]*$/)
    }
    { buf = buf $0 "\n" }
    END {
      n = length(buf)
      i = 1
      depth = 0
      in_deployments = 0
      in_dep = 0
      dep_booted = 0
      dep_layered = 0
      dep_container = 0
      dep_n_specs = 0
      dep_n_local = 0
      found_booted = 0
      booted_layered = 0
      booted_container = 0
      booted_n_specs = 0
      booted_n_local = 0
      parse_err = 0

      while (i <= n) {
        c = substr(buf, i, 1)
        if (c == " " || c == "\t" || c == "\r" || c == "\n") {
          i++
          continue
        }
        if (c == "\"") {
          i++
          val = ""
          closed = 0
          while (i <= n) {
            ch = substr(buf, i, 1)
            if (ch == "\\") {
              i++
              if (i > n) { parse_err = 1; break }
              esc = substr(buf, i, 1)
              val = val esc
              i++
            } else if (ch == "\"") {
              closed = 1
              i++
              break
            } else {
              val = val ch
              i++
            }
          }
          if (!closed || parse_err) { parse_err = 1; break }
          j = i
          while (j <= n) {
            ws = substr(buf, j, 1)
            if (ws == " " || ws == "\t" || ws == "\r" || ws == "\n") j++
            else break
          }
          if (depth > 0 && stack[depth] == "{" && substr(buf, j, 1) == ":") {
            cur_key[depth] = val
            i = j + 1
          } else {
            if (depth == 3 && in_dep && stack[3] == "{" && cur_key[3] == "container-image-reference" && val != "") {
              dep_container = 1
            }
            if (depth == 4 && in_dep && stack[4] == "[") {
              if (cur_key[3] == "requested-packages" && is_irlume_spec(val)) {
                dep_layered = 1
                if (!(val in dep_seen_all)) {
                  dep_seen_all[val] = 1
                  dep_specs[++dep_n_specs] = val
                }
              }
              if (cur_key[3] == "requested-local-packages" && is_irlume_spec(val)) {
                dep_layered = 1
                if (!(val in dep_seen_all)) {
                  dep_seen_all[val] = 1
                  dep_specs[++dep_n_specs] = val
                }
                if (!(val in dep_seen_local)) {
                  dep_seen_local[val] = 1
                  dep_local[++dep_n_local] = val
                }
              }
            }
            if (depth > 0 && stack[depth] == "{") cur_key[depth] = ""
          }
        } else if (c == "{") {
          depth++
          stack[depth] = "{"
          cur_key[depth] = ""
          if (depth == 3 && in_deployments && stack[2] == "[") {
            in_dep = 1
            dep_booted = 0
            dep_layered = 0
            dep_container = 0
            dep_n_specs = 0
            dep_n_local = 0
            delete dep_seen_all
            delete dep_seen_local
          }
          i++
        } else if (c == "[") {
          depth++
          stack[depth] = "["
          cur_key[depth] = ""
          if (depth == 2 && stack[1] == "{" && cur_key[1] == "deployments") {
            in_deployments = 1
          }
          i++
        } else if (c == "}" || c == "]") {
          if (depth <= 0) { parse_err = 1; break }
          if ((c == "}" && stack[depth] != "{") || (c == "]" && stack[depth] != "[")) {
            parse_err = 1
            break
          }
          if (depth == 3 && in_dep) {
            if (dep_booted) {
              found_booted = 1
              booted_layered = dep_layered
              booted_container = dep_container
              booted_n_specs = dep_n_specs
              for (k = 1; k <= dep_n_specs; k++) booted_specs[k] = dep_specs[k]
              booted_n_local = dep_n_local
              for (k = 1; k <= dep_n_local; k++) booted_local[k] = dep_local[k]
            }
            in_dep = 0
          }
          if (depth == 2 && in_deployments) {
            in_deployments = 0
          }
          cur_key[depth] = ""
          depth--
          if (depth > 0 && stack[depth] == "{") cur_key[depth] = ""
          i++
        } else if (c == ",") {
          if (depth > 0 && stack[depth] == "{") cur_key[depth] = ""
          i++
        } else {
          tok = ""
          while (i <= n) {
            ch = substr(buf, i, 1)
            if (ch ~ /[A-Za-z0-9.+_-]/) {
              tok = tok ch
              i++
            } else {
              break
            }
          }
          if (tok == "") { parse_err = 1; break }
          if (depth == 3 && in_dep && stack[3] == "{" && cur_key[3] == "booted" && tok == "true") {
            dep_booted = 1
          }
          if (depth > 0 && stack[depth] == "{") cur_key[depth] = ""
        }
      }
      if (mode == "state") {
        if (parse_err || depth != 0 || !found_booted) {
          print "unknown"
        } else if (booted_layered) {
          print "layered"
        } else if (booted_container) {
          print "baked_bootc"
        } else {
          print "baked_ostree"
        }
      } else if (!parse_err && depth == 0 && found_booted) {
        if (mode == "specs") {
          for (k = 1; k <= booted_n_specs; k++) print booted_specs[k]
        } else if (mode == "local_specs") {
          for (k = 1; k <= booted_n_local; k++) print booted_local[k]
        }
      }
    }
  '
}

ostree_irlume_state() {
  ostree_booted_irlume_info state
}

ostree_irlume_requested_specs() {
  ostree_booted_irlume_info specs
}

ostree_irlume_local_specs() {
  ostree_booted_irlume_info local_specs
}

# Validate a downloaded Copr .repo file before installing it into
# /etc/yum.repos.d/. Requires exactly one canonical section header, gpgcheck=1,
# HTTPS download.copr.fedorainfracloud.org baseurl and gpgkey for
# archledger/irlume, no foreign sections, no path traversal, and no unknown or
# unsafe directives.
validate_copr_repo_file() {
  repo_file="$1"
  [ -f "$repo_file" ] && [ ! -L "$repo_file" ] && [ -s "$repo_file" ] || return 1
  repo_bytes="$(wc -c < "$repo_file" 2>/dev/null)" || return 1
  [ "$repo_bytes" -gt 0 ] && [ "$repo_bytes" -le 8192 ] || return 1
  bad_bytes="$(LC_ALL=C tr -cd '\000-\010\013-\037\177-\377' < "$repo_file" | wc -c)" || return 1
  [ "$bad_bytes" -eq 0 ] || return 1
  LC_ALL=C awk -v want_sec="[$COPR_REPO_ID]" '
    BEGIN {
      sections = 0
      has_baseurl = 0
      has_gpgkey = 0
      has_gpgcheck = 0
      invalid = 0
    }
    NR > 64 { invalid = 1; exit }
    /^[[:space:]]*$/ || /^[[:space:]]*#/ { next }
    /^[[:space:]]*\[.*\][[:space:]]*$/ {
      sec = $0
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", sec)
      if (sec != want_sec || sections > 0) {
        invalid = 1
        exit
      }
      sections++
      next
    }
    {
      if (sections != 1) { invalid = 1; exit }
      eq = index($0, "=")
      if (eq <= 1) { invalid = 1; exit }
      k = substr($0, 1, eq - 1)
      v = substr($0, eq + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      if (k == "" || v == "" || seen[k]++) { invalid = 1; exit }
      if (k == "name") {
        next
      } else if (k == "type") {
        if (v != "rpm-md") { invalid = 1; exit }
      } else if (k == "baseurl") {
        if (v !~ /^https:\/\/download\.copr\.fedorainfracloud\.org\/results\/archledger\/irlume\/[A-Za-z0-9._\/$+-]+$/ || index(v, "..") > 0) {
          invalid = 1
          exit
        }
        has_baseurl = 1
      } else if (k == "gpgkey") {
        if (v !~ /^https:\/\/download\.copr\.fedorainfracloud\.org\/results\/archledger\/irlume\/[A-Za-z0-9._\/$+-]+\.gpg$/ || index(v, "..") > 0) {
          invalid = 1
          exit
        }
        has_gpgkey = 1
      } else if (k == "gpgcheck") {
        if (v != "1") { invalid = 1; exit }
        has_gpgcheck = 1
      } else if (k == "enabled") {
        if (v != "1" && v != "True" && v != "true") { invalid = 1; exit }
      } else if (k == "enabled_metadata" || k == "repo_gpgcheck") {
        if (v != "0" && v != "1") { invalid = 1; exit }
      } else if (k == "skip_if_unavailable") {
        if (v != "0" && v != "1" && v != "True" && v != "False" && v != "true" && v != "false") {
          invalid = 1
          exit
        }
      } else if (k == "cost" || k == "priority") {
        if (v !~ /^[0-9]+$/) { invalid = 1; exit }
      } else {
        invalid = 1
        exit
      }
    }
    END {
      exit (sections == 1 && has_baseurl == 1 && has_gpgkey == 1 && has_gpgcheck == 1 && invalid == 0) ? 0 : 1
    }
  ' "$repo_file"
}

# Fetch, strictly validate, and atomically install the signed Copr .repo file
# on Fedora Atomic / Universal Blue hosts. Returns 0 on install, 2 on network
# or version unavailability (allowing verified release-RPM fallback), and exits
# via die on tampered/invalid repo content or unsafe destination paths.
install_copr_repo_ostree() {
  ver="$(fedora_ostree_major_version "${VERSION_ID:-}")" || return 2
  need tr
  need wc
  need install
  copr_tmp="$(mktemp -d)" || die "could not create a temporary directory for the Copr repo file."
  copr_tmp_file="${copr_tmp}/irlume.repo"
  copr_url="https://copr.fedorainfracloud.org/coprs/${REPO}/repo/fedora-${ver}/archledger-irlume-fedora-${ver}.repo"
  if ! curl -fsSL --max-time 30 "$copr_url" -o "$copr_tmp_file" 2>/dev/null; then
    rm -rf "$copr_tmp"
    copr_tmp=""
    return 2
  fi
  if ! validate_copr_repo_file "$copr_tmp_file"; then
    die "downloaded Copr repository file failed validation (expected canonical section [${COPR_REPO_ID}], gpgcheck=1, and HTTPS download.copr.fedorainfracloud.org URLs); refusing to install into ${YUM_REPOS_DIR}."
  fi
  [ -d "$YUM_REPOS_DIR" ] && [ ! -L "$YUM_REPOS_DIR" ] \
    || die "repository directory ${YUM_REPOS_DIR} is missing or is a symlink; refusing to install Copr repo."
  copr_repo_dest="${YUM_REPOS_DIR}/${COPR_REPO_FILE}"
  [ ! -L "$copr_repo_dest" ] && [ ! -d "$copr_repo_dest" ] \
    || die "refusing to overwrite symlink or directory at ${copr_repo_dest}."
  copr_stage="$($SUDO mktemp "${YUM_REPOS_DIR}/.irlume-copr.XXXXXX")" \
    || die "could not create a temporary file in ${YUM_REPOS_DIR}."
  if ! $SUDO install -m 0644 -o root -g root "$copr_tmp_file" "$copr_stage" \
     || ! $SUDO mv -f "$copr_stage" "$copr_repo_dest"; then
    $SUDO rm -f "$copr_stage" >/dev/null 2>&1 || true
    copr_stage=""
    die "could not install Copr repository file ${copr_repo_dest}."
  fi
  copr_stage=""
  rm -rf "$copr_tmp"
  copr_tmp=""
  return 0
}

# Handle immutable hosts that do not use rpm-ostree (NixOS, SteamOS, openSUSE
# transactional-update, Vanilla OS abroot, and generic read-only /usr).
# Always terminates (exits 0 on NixOS, non-zero via die on unsupported mutable
# installs) without running any mutable package manager.
handle_non_ostree_immutable() {
  case "$1" in
    nixos)
      say "NixOS detected: irlume is configured declaratively via its flake module."
      say "Add irlume to your flake inputs and enable services.irlume:"
      say ""
      say "  inputs.irlume.url = \"github:${REPO}\";"
      say "  modules = [ irlume.nixosModules.irlume ];"
      say "  services.irlume.enable = true;"
      say ""
      say "Then rebuild with:  sudo nixos-rebuild switch --flake .#<host>"
      say "Full guide: https://github.com/${REPO}/blob/main/docs/user/NIXOS.md"
      say "Nothing was changed."
      exit 0
      ;;
    steamos)
      say "SteamOS detected (A/B immutable root filesystem): SteamOS updates wipe /usr,"
      say "so pacman/yay/paru installs do not survive OS updates."
      say "Use the systemd-sysext workflow (packaging/sysext/build-sysext.sh) instead:"
      say "  https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      die "refusing mutable Arch/pacman install on SteamOS."
      ;;
    transactional)
      say "openSUSE MicroOS / Aeon / Kalpa detected (transactional read-only root)."
      say "No hosted openSUSE RPM repository exists for irlume yet."
      say "See transactional-update, from-source, and systemd-sysext instructions:"
      say "  https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      die "refusing mutable dnf/zypper install on transactional-update host."
      ;;
    abroot)
      say "Vanilla OS detected (A/B immutable root managed by abroot)."
      say "Mutable apt-get installs cannot modify the read-only root directly."
      say "See abroot and systemd-sysext instructions (packaging/sysext/build-sysext.sh):"
      say "  https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      die "refusing mutable apt-get install on Vanilla OS (abroot)."
      ;;
    readonly-usr)
      say "Read-only /usr detected: mutable package managers cannot install into /usr."
      say "Use the systemd-sysext workflow (packaging/sysext/build-sysext.sh):"
      say "  https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      die "refusing mutable install on read-only /usr host."
      ;;
  esac
}

# Fetch SHA256SUMS into $1 (a temp dir) and verify its GPG signature against the
# pinned key. Every published irlume release ships SHA256SUMS.asc, so a MISSING
# signature is treated as an attack (signature stripping), not a soft fallback:
# an attacker who can serve a modified release would otherwise just omit the
# .asc to disable enforcement. The script therefore fails closed by default and
# aborts when the signature is absent or gpg is missing. IRLUME_INSECURE_NO_SIG=1
# is the explicit, documented escape hatch for the rare case of installing on a
# box with no gpg where the user accepts HTTPS+SHA256 only.
fetch_sums() {
  d="$1"
  fetch_run curl -fsSL "${RELEASE_BASE}/SHA256SUMS" -o "${d}/SHA256SUMS" \
    || die "could not fetch SHA256SUMS from the latest release."

  if [ "${IRLUME_INSECURE_NO_SIG:-}" = "1" ]; then
    warn "IRLUME_INSECURE_NO_SIG=1 set: skipping GPG signature verification (HTTPS + SHA256 only)."
    return 0
  fi

  command -v gpg >/dev/null 2>&1 \
    || die "gpg is required to verify the release signature. Install gnupg, or (not recommended) set IRLUME_INSECURE_NO_SIG=1 to trust HTTPS + SHA256 only."
  fetch_run curl -fsSL "${RELEASE_BASE}/SHA256SUMS.asc" -o "${d}/SHA256SUMS.asc" 2>/dev/null \
    || die_verify "SHA256SUMS.asc not found for this release. Every irlume release is signed; a missing signature may mean the download was tampered with. Refusing to install."

  # Throwaway keyring holding only the pinned key: nothing else can sign,
  # and the user's own keyring is never read or written.
  kh="${d}/gnupg"
  mkdir -p "$kh" && chmod 700 "$kh"
  printf '%s\n' "$KEY_ASC" | GNUPGHOME="$kh" gpg --batch --import >/dev/null 2>&1 \
    || die_verify "could not import the pinned irlume key; cannot verify the release signature."
  gpg_out="$(GNUPGHOME="$kh" gpg --batch --status-fd 1 --verify "${d}/SHA256SUMS.asc" "${d}/SHA256SUMS" 2>/dev/null)" \
    || die_verify "SHA256SUMS signature did NOT verify against the pinned irlume key ${KEY_FP}; refusing to install."
  if printf '%s\n' "$gpg_out" | grep -Eq '^\[GNUPG:\] GOODSIG ' \
       && printf '%s\n' "$gpg_out" | grep -Eq "^\[GNUPG:\] VALIDSIG ${KEY_FP} "; then
    say "SHA256SUMS GPG signature verified against the pinned irlume key."
  else
    die_verify "SHA256SUMS signature did NOT verify against the pinned irlume key ${KEY_FP}; refusing to install."
  fi
}

# Publish status and cleanup disposition in one atomic rename. Publication is
# the last operation observable by another process. A normal parent waits
# for it before the first reaping wait. A standalone failing download removes
# its private directory only after saving the status it will actually return.
fetch_publish() {
  rc="$1"
  trap - EXIT
  printf '%s %s\n' "$rc" "${fetch_keep:--}" > "$fetch_completion.part"
  mv "$fetch_completion.part" "$fetch_completion"
  if [ "${auto_tmp:-0}" -eq 1 ]; then
    rm -f "$fetch_completion"
    if [ "$rc" -ne 0 ] && [ "${fetch_keep:-}" != keep ]; then
      rm -rf "$tmp"
    fi
  fi
  exit "$rc"
}

# Determine the current job, using a parent-shell redirection: a jobs command
# substitution cannot see dash's own job table. Each shell owns only its direct
# asynchronous job. Unknown output never authorizes a signal or removal, and
# never fakes activity. A failed report/write is unknown; a successful empty
# report means the job is gone.
fetch_job_state() {
  fetch_state=unknown
  job_capture "$1" || return 0
  state="$(job_report_state "$1")" || state=unknown
  case "$state" in
    Running|Stopped*|Suspended*) fetch_state=running ;;
    ''|Done*|Terminated*|Killed*|Interrupt*|Hangup*|Exit*) fetch_state=finished ;;
    *) fetch_state=unknown ;;
  esac
}

# Cancel one direct child only when publication is absent and its job is
# observably live or stopped. If the child exited between inspection and kill,
# it has not been reaped yet, so its PID is still owned here. wait then reaps
# that exact child before any directory cleanup.
fetch_cancel() {
  [ -n "${1:-}" ] || return 0
  [ ! -f "$1" ] || return 0
  [ -n "${!-}" ] || return 0
  fetch_job_state "$2"
  case "$fetch_state" in
    running)
      kill -s TERM "${!-}" 2>/dev/null || true
      wait "${!-}" 2>/dev/null || true
      return 0
      ;;
    finished) return 0 ;;
    unknown) return 1 ;;
  esac
}

# Wait for publication before the first normal reap. The initial state is
# finished so an already-published worker can be reaped without jobs being
# queried. A terminal jobs report may consume Dash's saved status, and a
# missing completion is therefore unknown, not success. Once read, the record
# is the status authority: wait is reap-only and cannot turn it into 127.
fetch_wait() {
  fetch_wait_rc=0
  fetch_keep=""
  fetch_state=finished
  while [ ! -f "$1" ]; do
    fetch_job_state "$2"
    case "$fetch_state" in
      running) sleep 0.1 ;;
      finished) break ;;
      unknown) fetch_keep="keep"; return 1 ;;
    esac
  done
  if [ ! -f "$1" ]; then
    fetch_keep="keep"
    return 1
  fi
  IFS=' ' read -r fetch_wait_rc fetch_keep < "$1" || {
    fetch_wait_rc=1
    fetch_keep="keep"
  }
  case "$fetch_keep" in
    keep) [ "$fetch_wait_rc" -ne 0 ] || fetch_wait_rc=1 ;;
    -) ;;
    *) fetch_keep="keep"; fetch_wait_rc=1 ;;
  esac
  wait "${!-}" 2>/dev/null || true
  return "$fetch_wait_rc"
}

# Propagate cleanup disposition without replacing the cancellation status.
# A missing record leaves the current disposition unchanged. A keep or an
# unreadable/invalid record is always conservative, at every nested parent.
fetch_honor_disposition() {
  [ -f "$1" ] || return 0
  if IFS=' ' read -r _ fetch_completion_keep < "$1"; then
    case "$fetch_completion_keep" in
      keep) fetch_keep="keep" ;;
      -) ;;
      *) fetch_keep="keep" ;;
    esac
  else
    fetch_keep="keep"
  fi
}

fetch_abort() {
  rc="$1"
  trap '' HUP INT TERM
  if ! fetch_cancel "$fetch_command_done" "${fetch_abort_report:-$fetch_command_report}"; then
    fetch_keep="keep"
  else
    wait 2>/dev/null || true
  fi
  fetch_honor_disposition "$fetch_command_done"
  exit "$rc"
}
fetch_run() {
  fetch_command_done="${tmp}/.command-complete"
  fetch_command_report="${tmp}/.command-jobs"
  fetch_command_child_report="${tmp}/.command-child-jobs"
  rm -f "$fetch_command_done" "$fetch_command_done.part" "$fetch_command_report" \
    "$fetch_command_child_report"
  (
    auto_tmp=0
    # Parent and child own different job tables. Their report writes must not
    # truncate one another and make a live job look transiently empty.
    fetch_abort_report="$fetch_command_child_report"
    fetch_completion="$fetch_command_done"
    trap 'fetch_publish "$?"' EXIT
    trap 'fetch_abort 129' HUP
    trap 'fetch_abort 130' INT
    trap 'fetch_abort 143' TERM
    # A foreground download could defer this publisher's own trap. Wait on it
    # asynchronously so cancellation reaches the child, then publish.
    env --default-signal=HUP,INT,TERM "$@" &
    command_rc=0
    wait "${!-}" || command_rc=$?
    fetch_abort "$command_rc"
  ) &
  command_rc=0
  fetch_wait "$fetch_command_done" "$fetch_command_report" || command_rc=$?
  rm -f "$fetch_command_done" "$fetch_command_done.part" "$fetch_command_report" \
    "$fetch_command_child_report"
  if [ "$command_rc" -gt 128 ]; then
    fetch_abort "$command_rc"
  fi
  return "$command_rc"
}

# fetch_verified's EXIT trap. A parent-owned directory survives publication
# and reaping; its parent decides when to delete it. In standalone mode,
# fetch_publish removes the directory after recording a failure. Unknown state
# always preserves the directory. Every marker is inside that private directory.
fetch_cleanup() {
  rc=$?
  trap - EXIT
  # A failed mktemp leaves no private directory and no legitimate completion
  # path. Never turn that empty directory into a file beside a shared tmp root.
  if [ -z "$tmp" ]; then
    exit "$rc"
  fi
  if [ -n "$tmp" ] && [ "${fetch_keep:-}" != keep ]; then
    rm -f "${tmp}/.command-complete" "${tmp}/.command-complete.part" \
      "${tmp}/.command-jobs" "${tmp}/.command-child-jobs" || true
  fi
  fetch_completion="${tmp}/.fetch-complete"
  fetch_publish "$rc"
}

# Download and verify the release asset whose SHA256SUMS line contains $1.
# $2 is the already parent-owned temporary directory; a one-argument call for
# the standalone test still creates its own. The result path is the only
# stdout line. Fetch helpers make each command wait interruptible, so killing
# this subshell also cancels its active network command before directory
# cleanup, rather than only moving Bash's deferred trap down one level. The
# body uses braces: & already supplies the worker subshell, and another pair
# of parentheses would separate its PID from the shell that owns these traps.
fetch_verified() {
  match="$1"
  tmp="${2:-}"
  auto_tmp=0
  fetch_keep=""
  fetch_command_done=""
  fetch_command_report=""
  trap fetch_cleanup EXIT
  trap 'fetch_abort 129' HUP
  trap 'fetch_abort 130' INT
  trap 'fetch_abort 143' TERM
  if [ -z "$tmp" ]; then
    auto_tmp=1
    tmp="$(mktemp -d)" || die "could not create a temporary directory for the download."
    case "$tmp" in
      /*) ;;
      *)
        tmp="$(cd -- "$tmp" && pwd)" \
          || die "could not resolve the temporary download directory."
        ;;
    esac
  fi
  fetch_sums "$tmp"
  # Anchored patterns: a future .sig/.sha256 sibling must never be selected
  # as "the package", and multiple matches are an error, not first-wins.
  # Anchored, asset-name-accurate patterns (must match the actual lane names:
  # irlume_0.10.0_amd64.deb, irlume-0.10.0-1.fc44.x86_64.rpm,
  # irlume-0.10.0-1-x86_64.pkg.tar.zst). The selinux noarch RPM must NOT match.
  case "$match" in
    '_amd64.deb')          re='^[0-9a-f]{64}[[:space:]]+irlume_[^/]*_amd64\.deb$' ;;
    *'.x86_64.rpm')        re='^[0-9a-f]{64}[[:space:]]+irlume-[0-9][^/]*'"$(printf '%s' "$match" | sed 's/[.[\*^$]/\\&/g')"'$' ;;
    '_x86_64.pkg.tar.zst') re='^[0-9a-f]{64}[[:space:]]+irlume-[0-9][^/]*-x86_64\.pkg\.tar\.zst$' ;;
    *) re='^[0-9a-f]{64}[[:space:]]+[^/]*'"$(printf '%s' "$match" | sed 's/[.[\*^$]/\\&/g')"'$' ;;
  esac
  n_matches="$(grep -Ec -- "$re" "${tmp}/SHA256SUMS" || true)"
  [ "$n_matches" -eq 1 ] || die "expected exactly one release asset matching '$match' in SHA256SUMS, found ${n_matches}."
  line="$(grep -E -- "$re" "${tmp}/SHA256SUMS")"
  name="$(printf '%s' "$line" | awk '{print $NF}')"
  # The path handed back is a file directly in $tmp, so the name must be a
  # plain file name: not empty, not . or .., and without a slash. Every
  # name scripts/verify-release-assets.py accepts in a release's SHA256SUMS
  # is one.
  case "$name" in
    ''|.|..|*/*) die "the SHA256SUMS entry for '${match}' is not a plain file name; refusing to download it." ;;
  esac
  say "downloading ${name} ..."
  fetch_run curl -fSL --progress-bar "${RELEASE_BASE}/${name}" -o "${tmp}/${name}" \
    || die "download of ${name} failed."
  say "verifying checksum ..."
  ( cd "$tmp" && printf '%s\n' "$line" | sha256sum -c - >/dev/null 2>&1 ) \
    || die_verify "CHECKSUM MISMATCH on ${name}; refusing to install."
  printf '%s/%s\n' "$tmp" "$name"
}

# Start one verified fetch in the background. download_dir is assigned before
# the worker can receive a signal, so on_exit already owns its directory.
# The worker and its current network command each have their own direct job;
# waiting for both levels stops cancellation at a foreground command wait.
# Answer reading and validation use shell builtins, not another deferred
# command substitution. download_dir remains owned on every failure path.
fetch_release() {
  fetch_keep=""
  download_dir="$(mktemp -d)" || {
    printf '\033[1;31m[irlume]\033[0m %s\n' "could not create a temporary directory for the download." >&2
    return 1
  }
  case "$download_dir" in
    /*) ;;
    *)
      if ! abs_download_dir="$(cd -- "$download_dir" && pwd)"; then
        rm -rf -- "$download_dir" 2>/dev/null || true
        download_dir=""
        printf '\033[1;31m[irlume]\033[0m %s\n' "could not resolve the temporary download directory." >&2
        return 1
      fi
      download_dir="$abs_download_dir"
      ;;
  esac
  fetch_done="${download_dir}/.fetch-complete"
  fetch_job_report="${download_dir}/.fetch-jobs"
  fetch_rc=0
  fetch_verified "$1" "$download_dir" > "$download_dir/.fetch-result" &
  fetch_wait "$fetch_done" "$fetch_job_report" || fetch_rc=$?
  # An unclear state or keep record deliberately preserves directory and
  # report ownership. Otherwise publication allowed the reap-only wait.
  if [ "$fetch_state" != unknown ] && [ "$fetch_keep" != keep ]; then
    rm -f "$fetch_done" "$fetch_done.part" "$fetch_job_report"
    fetch_done=""
  fi
  [ "$fetch_rc" -eq 0 ] || return "$fetch_rc"
  result=""
  IFS= read -r result < "$download_dir/.fetch-result" || return 1
  case "$result" in
    "$download_dir"/*) result_name=${result#"$download_dir"/} ;;
    *) return 1 ;;
  esac
  case "$result_name" in
    ''|.|..|*/*) return 1 ;;
  esac
  [ -f "$result" ] || return 1
  rm -f "$download_dir/.fetch-result" || return 1
  fetch_result="$result"
  return 0
}

# --- Channel-resilience helpers ---------------------------------------------
# The release lane is the fallback for every distro lane. Guards make the
# fallback upgrade-only: no downgrade, no flip-flop when a lane recovers.

force_reinstall() {
  [ "${IRLUME_FORCE:-}" = "1" ] && [ "${IRLUME_UPDATE:-}" != "1" ]
}

rpm_installed() {
  command -v rpm >/dev/null 2>&1 && rpm -q irlume >/dev/null 2>&1
}

rpm_evr_from_query() {
  printf '%s\n' "$1" \
    | awk 'NR == 1 && NF == 1 && $1 != "" { v = $1 } END { if (NR == 1 && v != "") print v; else exit 1 }'
}

rpm_installed_evr() {
  command -v rpm >/dev/null 2>&1 || return 1
  rpm_evr_raw="$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' irlume 2>/dev/null)" || return 1
  rpm_evr_from_query "$rpm_evr_raw"
}

# Validate an RPM Epoch:Version-Release string strictly before passing its
# components to rpm --eval so no macro or Lua metacharacters can enter.
rpm_evr_valid() {
  case "$1" in
    ''|*[!0-9A-Za-z.:+~^_-]*) return 1 ;;
  esac
  rpm_e="${1%%:*}"
  rpm_vr="${1#*:}"
  [ "$rpm_e" != "$1" ] || return 1
  rpm_v="${rpm_vr%%-*}"
  rpm_r="${rpm_vr#*-}"
  [ "$rpm_v" != "$rpm_vr" ] || return 1
  case "$rpm_e" in ''|*[!0-9]*) return 1 ;; esac
  case "$rpm_v" in ''|*:*|*-*) return 1 ;; esac
  case "$rpm_r" in ''|*:*|*-*) return 1 ;; esac
  return 0
}

# Compare two RPM Epoch:Version-Release strings using numeric epoch order
# followed by rpm's built-in rpm.vercmp on version then release.
# Prints -1 (cand < have), 0 (equal), or 1 (cand > have).
rpm_compare_evr() {
  rpm_evr_valid "$1" || die "could not parse RPM version '${1}'."
  rpm_evr_valid "$2" || die "could not parse RPM version '${2}'."
  if [ "$1" = "$2" ]; then
    printf '0\n'
    return 0
  fi
  rpm_ce="${1%%:*}"; rpm_cvr="${1#*:}"; rpm_cv="${rpm_cvr%%-*}"; rpm_cr="${rpm_cvr#*-}"
  rpm_he="${2%%:*}"; rpm_hvr="${2#*:}"; rpm_hv="${rpm_hvr%%-*}"; rpm_hr="${rpm_hvr#*-}"
  rpm_ecmp="$(awk -v a="$rpm_ce" -v b="$rpm_he" 'BEGIN { if (a + 0 < b + 0) print -1; else if (a + 0 > b + 0) print 1; else print 0 }')"
  if [ "$rpm_ecmp" != "0" ]; then
    printf '%s\n' "$rpm_ecmp"
    return 0
  fi
  rpm --eval "%{lua: local c = rpm.vercmp('${rpm_cv}', '${rpm_hv}'); if c == 0 then c = rpm.vercmp('${rpm_cr}', '${rpm_hr}') end; print(c)}"
}

apt_install_ppa() {
  if force_reinstall; then
    $SUDO apt-get install -y --reinstall "$@"
  else
    $SUDO apt-get install -y "$@"
  fi
}

# On Fedora/RHEL, `dnf reinstall` requires the exact currently installed NEVR
# and fails when Copr carries a newer build. Under IRLUME_FORCE=1 on an
# existing RPM, run `dnf upgrade` first and only run `dnf reinstall` if the
# installed EVR did not change.
dnf_install_copr() {
  if force_reinstall && rpm_installed; then
    rpm_before="$(rpm_installed_evr || true)"
    $SUDO dnf -y upgrade "$@" || return $?
    rpm_after="$(rpm_installed_evr || true)"
    if [ -n "$rpm_before" ] && [ "$rpm_after" = "$rpm_before" ]; then
      $SUDO dnf -y reinstall "$@"
    fi
  else
    $SUDO dnf -y install "$@"
  fi
}

deb_status_from_query() {
  printf '%s\n' "$1" \
    | awk -F '\t' 'NR == 1 && NF == 2 && $1 != "" { s = $1 } END { if (NR == 1 && s != "") print s }'
}

deb_version_from_query() {
  printf '%s\n' "$1" \
    | awk -F '\t' 'NR == 1 && NF == 2 && ($1 == "install ok installed" || $1 == "hold ok installed") && $2 != "" { v = $2 } END { if (NR == 1 && v != "") print v }'
}

deb_version_installed() {
  deb_query_out="$(dpkg-query -W -f '${Status}\t${Version}\n' irlume 2>/dev/null)" || return 0
  deb_version_from_query "$deb_query_out"
}

# $1 = candidate version, $2 = installed version ("" = fresh install).
# Exits 0 (install) when candidate is strictly newer or nothing is installed.
# Under IRLUME_FORCE=1 (outside IRLUME_UPDATE=1), equal versions are also
# allowed while downgrades (candidate < installed) are still refused.
should_install_deb() {
  cand="$1"; have="$2"
  [ -z "$have" ] && return 0
  need dpkg
  if force_reinstall; then
    deb_cmp_op=lt
  else
    deb_cmp_op=le
  fi
  deb_cmp_rc=0
  dpkg --compare-versions "$cand" "$deb_cmp_op" "$have" || deb_cmp_rc=$?
  case "$deb_cmp_rc" in
    0) return 1 ;;
    1) return 0 ;;
    *) die "dpkg --compare-versions failed comparing ${cand} against installed ${have}." ;;
  esac
}

# Install the verified release package with the package command "$@", as
# root, then remove its directory. The package is this shell's only
# asynchronous job; exec keeps it a direct child. GNU env resets dispositions
# in that child without a wrapper, including SIGINT inherited as ignored,
# which POSIX shells cannot restore with trap. wait is
# interruptible by a trapped signal, so on_exit runs while the child may still
# read the verified file. Its job-state test preserves an outstanding child
# and removes the download before launch, after reaping, or on ordinary
# failure. No PID liveness or /proc permission check is involved.
install_verified() {
  pkg_dir="$download_dir"
  download_dir=""
  pkg_rc=0
  job_report="$pkg_dir/.package-jobs"
  # A background shell substitutes /dev/null for stdin, but only fd 0.
  # Save the caller's input and duplicate it over stdin before exec, so sudo
  # sees the original stream without needing any extra descriptor preserved.
  exec 9<&0
  (
    # Unlike trap here, env --default-signal also resets an inherited ignore.
    # exec keeps env and then the package command in this same direct child.
    exec env --default-signal=HUP,INT,TERM $SUDO "$@" <&9
  ) &
  exec 9<&-
  wait "$!" || pkg_rc=$?
  download_dir="$pkg_dir"
  [ "$pkg_rc" -eq 0 ] || exit "$pkg_rc"
  download_dir=""
  rm -rf "$pkg_dir"
  rm -f "$job_report"
  pkg_dir=""
  job_report=""
}

install_deb_release() {
  deb_recover="${1:-}"
  # The archive's lists must be present for the .deb's dependencies
  # (libtss2-tctildr0 and friends come from the Ubuntu repositories), so
  # refresh what this machine already has configured - never the unserved
  # PPA - before anything else on this path. A failed refresh warns and
  # continues: the existing lists may already satisfy the dependencies.
  $SUDO apt-get update || warn "apt-get update failed; installing with the current package lists."
  fetch_release '_amd64.deb'
  deb="$fetch_result"
  cand="$(basename "$deb" | sed -n 's/^irlume_\(.*\)_amd64.deb$/\1/p')"
  [ -n "$cand" ] || die "could not parse the release .deb filename: $(basename "$deb")"
  deb_query_rc=0
  deb_query_out="$(dpkg-query -W -f '${Status}\t${Version}\n' irlume 2>/dev/null)" || deb_query_rc=$?
  deb_status=""
  have=""
  case "$deb_query_rc" in
    0)
      deb_status="$(deb_status_from_query "$deb_query_out")"
      [ -n "$deb_status" ] || die "could not parse installed Debian package state from dpkg-query."
      have="$(deb_version_from_query "$deb_query_out")"
      ;;
    1)
      deb_status=""
      have=""
      ;;
    *)
      die "could not query installed Debian package state via dpkg-query (exit ${deb_query_rc})."
      ;;
  esac
  if ! should_install_deb "$cand" "$have"; then
    if force_reinstall; then
      say "release .deb ${cand} is older than the installed ${have}; refusing to downgrade."
    else
      say "release .deb ${cand} is not newer than the installed ${have}; already current."
    fi
    download_dir=""
    rm -rf "$(dirname "$deb")"
    return 0
  fi
  if [ "$deb_status" = "hold ok installed" ]; then
    die "irlume ${have} is held by apt/dpkg; refusing automatic upgrade to ${cand}. Unhold it first with: sudo apt-mark unhold irlume"
  fi
  if [ "$deb_recover" = "recover" ]; then
    # Restrict destructive recovery strictly to explicitly recognized broken
    # installation states, and only after the verified replacement .deb is
    # already on disk. Never purge residual config-files, healthy or held
    # packages, or failed/empty dpkg-query results.
    case "$deb_status" in
      "install ok half-installed"|"install reinstreq half-installed"|\
      "install ok half-configured"|"install reinstreq half-configured"|\
      "install ok unpacked"|"install reinstreq unpacked")
        warn "cleaning up broken Debian package state (${deb_status}) before installing verified .deb."
        $SUDO apt-get purge -y irlume >/dev/null 2>&1 || true
        ;;
    esac
  fi
  if force_reinstall; then
    install_verified apt-get install -y --reinstall "$deb"
  else
    install_verified apt-get install -y "$deb"
  fi
}

install_rpm_release() {
  # Match a release RPM for this Fedora release, when one is published
  # (the last release RPMs were v0.11.1's fc43/fc44 x86_64 builds).
  ver="${VERSION_ID:-}"
  [ -n "$ver" ] || die "Fedora family without VERSION_ID; cannot pick a release RPM. Install from Copr when it is back."
  # A Fedora release number is digits (VERSION_ID=44), as is the N of the
  # .fcN a release RPM's name carries, so any other value names no release
  # RPM and stops here.
  case "$ver" in
    *[!0123456789]*) die "Fedora family with a VERSION_ID that is not a Fedora release number; cannot pick a release RPM. Install from Copr when it is back." ;;
  esac
  fetch_release ".fc${ver}.x86_64.rpm" || \
    die "no verified release RPM for fc${ver}; the lines above say why. Install from Copr when it is back."
  rpm_path="$fetch_result"
  need rpm
  rpm_query_rc=0
  rpm_have_out="$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' irlume 2>/dev/null)" || rpm_query_rc=$?
  have_evr=""
  case "$rpm_query_rc" in
    0)
      have_evr="$(rpm_evr_from_query "$rpm_have_out")" \
        || die "could not parse installed RPM version from rpm -q irlume."
      ;;
    1)
      have_evr=""
      ;;
    *)
      die "could not query installed RPM version via rpm -q irlume (exit ${rpm_query_rc})."
      ;;
  esac
  if [ -n "$have_evr" ]; then
    rpm_cand_out="$(rpm -qp --nosignature --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' "${rpm_path}" 2>/dev/null)" \
      || die "could not query candidate release RPM metadata via rpm -qp."
    cand_evr="$(rpm_evr_from_query "$rpm_cand_out")" \
      || die "could not parse candidate release RPM version from rpm -qp."
    rpm_cmp_rc=0
    rpm_cmp="$(rpm_compare_evr "$cand_evr" "$have_evr")" || rpm_cmp_rc=$?
    [ "$rpm_cmp_rc" -eq 0 ] || die "rpm version comparison failed comparing ${cand_evr} against installed ${have_evr}."
    case "$rpm_cmp" in
      1)
        install_verified dnf -y install "${rpm_path}"
        return 0
        ;;
      0)
        if force_reinstall; then
          install_verified dnf -y reinstall "${rpm_path}"
          return 0
        fi
        say "release RPM ${cand_evr} is not newer than the installed ${have_evr}; already current."
        download_dir=""
        rm -rf "$(dirname "$rpm_path")"
        return 0
        ;;
      -1)
        if force_reinstall; then
          say "release RPM ${cand_evr} is older than the installed ${have_evr}; refusing to downgrade."
        else
          say "release RPM ${cand_evr} is not newer than the installed ${have_evr}; already current."
        fi
        download_dir=""
        rm -rf "$(dirname "$rpm_path")"
        return 0
        ;;
      *)
        die "unexpected rpm version comparison output '${rpm_cmp}' comparing ${cand_evr} against installed ${have_evr}."
        ;;
    esac
  fi
  install_verified dnf -y install "${rpm_path}"
}

ostree_refuse_if_baked() {
  rpm_installed || return 0
  ostree_state="$(ostree_irlume_state)"
  case "$ostree_state" in
    layered) return 0 ;;
    baked_bootc)
      die "irlume is baked into the bootc base image (not layered via rpm-ostree). Refusing to layer over it; update via 'sudo bootc upgrade' or rebuild your Containerfile. See https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      ;;
    baked_ostree)
      die "irlume is baked into the ostree base image (not layered via rpm-ostree). Refusing to layer over it; update your base image instead. See https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      ;;
    *)
      die "could not determine whether irlume is layered or baked from 'rpm-ostree status --json'; refusing to layer over an unknown deployment state."
      ;;
  esac
}

# Replace any existing booted irlume spec(s) atomically when installing a local
# verified release RPM via rpm-ostree (rpm-ostree refuses a second local/repo
# irlume request unless the existing spec is passed to --uninstall in the same
# transaction).
ostree_install_verified_rpm() {
  rpm_target="$1"
  existing_specs="$2"
  ostree_nl='
'
  set -- rpm-ostree install --idempotent
  rest="$existing_specs"
  while [ -n "$rest" ]; do
    case "$rest" in
      *"$ostree_nl"*)
        spec="${rest%%"$ostree_nl"*}"
        rest="${rest#*"$ostree_nl"}"
        ;;
      *)
        spec="$rest"
        rest=""
        ;;
    esac
    [ -n "$spec" ] || continue
    set -- "$@" --uninstall "$spec"
  done
  set -- "$@" "$rpm_target"
  install_verified "$@"
}

# Layer irlume from Copr via rpm-ostree. If irlume was previously layered from a
# local release RPM, atomically uninstall that local spec in the same
# transaction to migrate back to Copr. Uses --unchanged-exit-77 so an already-
# requested Copr package does not falsely claim a new staged deployment.
# Returns 0 when staged, 77 when already requested, or another non-zero code on
# Copr/rpm-ostree failure (triggering verified release-RPM fallback).
ostree_install_copr_irlume() {
  local_specs=""
  if rpm_installed; then
    local_specs="$(ostree_irlume_local_specs)"
  fi
  ostree_nl='
'
  set -- rpm-ostree install --idempotent --unchanged-exit-77
  rest="$local_specs"
  while [ -n "$rest" ]; do
    case "$rest" in
      *"$ostree_nl"*)
        spec="${rest%%"$ostree_nl"*}"
        rest="${rest#*"$ostree_nl"}"
        ;;
      *)
        spec="$rest"
        rest=""
        ;;
    esac
    [ -n "$spec" ] || continue
    set -- "$@" --uninstall "$spec"
  done
  set -- "$@" irlume
  ostree_copr_rc=0
  $SUDO "$@" || ostree_copr_rc=$?
  return "$ostree_copr_rc"
}

install_rpm_ostree_release() {
  ver_raw="${VERSION_ID:-}"
  [ -n "$ver_raw" ] || die "Fedora Atomic family without VERSION_ID; cannot pick a release RPM. Install from Copr when it is back."
  ver="$(fedora_ostree_major_version "$ver_raw")" \
    || die "Fedora family with a VERSION_ID that is not a Fedora release number; cannot pick a release RPM. Install from Copr when it is back."
  need rpm
  need rpm-ostree
  ostree_refuse_if_baked
  fetch_release ".fc${ver}.x86_64.rpm" || \
    die "no verified release RPM for fc${ver}; the lines above say why. Install from Copr when it is back."
  rpm_path="$fetch_result"
  rpm_query_rc=0
  rpm_have_out="$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' irlume 2>/dev/null)" || rpm_query_rc=$?
  have_evr=""
  case "$rpm_query_rc" in
    0)
      have_evr="$(rpm_evr_from_query "$rpm_have_out")" \
        || die "could not parse installed RPM version from rpm -q irlume."
      ;;
    1)
      have_evr=""
      ;;
    *)
      die "could not query installed RPM version via rpm -q irlume (exit ${rpm_query_rc})."
      ;;
  esac
  if [ -n "$have_evr" ]; then
    rpm_cand_out="$(rpm -qp --nosignature --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' "${rpm_path}" 2>/dev/null)" \
      || die "could not query candidate release RPM metadata via rpm -qp."
    cand_evr="$(rpm_evr_from_query "$rpm_cand_out")" \
      || die "could not parse candidate release RPM version from rpm -qp."
    rpm_cmp_rc=0
    rpm_cmp="$(rpm_compare_evr "$cand_evr" "$have_evr")" || rpm_cmp_rc=$?
    [ "$rpm_cmp_rc" -eq 0 ] || die "rpm version comparison failed comparing ${cand_evr} against installed ${have_evr}."
    case "$rpm_cmp" in
      1)
        ostree_existing="$(ostree_irlume_requested_specs)"
        ostree_install_verified_rpm "${rpm_path}" "$ostree_existing"
        ostree_staged=1
        return 0
        ;;
      0)
        if force_reinstall; then
          ostree_existing="$(ostree_irlume_requested_specs)"
          ostree_install_verified_rpm "${rpm_path}" "$ostree_existing"
          ostree_staged=1
          return 0
        fi
        say "release RPM ${cand_evr} is not newer than the installed ${have_evr}; already current."
        download_dir=""
        rm -rf "$(dirname "$rpm_path")"
        return 0
        ;;
      -1)
        if force_reinstall; then
          say "release RPM ${cand_evr} is older than the installed ${have_evr}; refusing to downgrade."
        else
          say "release RPM ${cand_evr} is not newer than the installed ${have_evr}; already current."
        fi
        download_dir=""
        rm -rf "$(dirname "$rpm_path")"
        return 0
        ;;
      *)
        die "unexpected rpm version comparison output '${rpm_cmp}' comparing ${cand_evr} against installed ${have_evr}."
        ;;
    esac
  fi
  install_verified rpm-ostree install --idempotent "${rpm_path}"
  ostree_staged=1
}

install_pkg_release() {
  need pacman
  need vercmp
  fetch_release '_x86_64.pkg.tar.zst'
  pkg="$fetch_result"
  cand="$(basename "$pkg" | sed -n 's/^irlume-\(.*\)-x86_64.pkg.tar.zst$/\1/p')"
  [ -n "$cand" ] || die "could not parse the release package filename: $(basename "$pkg")"
  arch_query_rc=0
  arch_query_err="${download_dir}/.pacman-query.err"
  arch_query_out="$(cd -- "$download_dir" && LC_ALL=C pacman -Q irlume 2>"$arch_query_err")" || arch_query_rc=$?
  arch_err_text="$(grep -v '^warning: ' "$arch_query_err" 2>/dev/null || true)"
  rm -f "$arch_query_err"
  if [ "$arch_query_rc" -eq 0 ]; then
    have="$(printf '%s\n' "$arch_query_out" | awk 'NR == 1 && NF == 2 { v = $2 } END { if (NR == 1 && v != "") print v; else exit 1 }')" \
      || die "could not parse installed Arch package version from pacman -Q irlume."
  elif [ "$arch_query_rc" -eq 1 ] && [ -z "$arch_query_out" ] \
       && [ "$arch_err_text" = "error: package 'irlume' was not found" ]; then
    have=""
  else
    die "could not query installed Arch package version via pacman -Q irlume."
  fi
  if [ -n "$have" ]; then
    arch_cmp_rc=0
    arch_cmp="$(vercmp "$cand" "$have")" || arch_cmp_rc=$?
    [ "$arch_cmp_rc" -eq 0 ] || die "vercmp failed comparing ${cand} against installed ${have}."
    case "$arch_cmp" in
      1) ;;
      0)
        if ! force_reinstall; then
          say "release package ${cand} is not newer than the installed ${have}; already current."
          download_dir=""
          rm -rf "$(dirname "$pkg")"
          return 0
        fi
        ;;
      -1)
        if force_reinstall; then
          say "release package ${cand} is older than the installed ${have}; refusing to downgrade."
        else
          say "release package ${cand} is not newer than the installed ${have}; already current."
        fi
        download_dir=""
        rm -rf "$(dirname "$pkg")"
        return 0
        ;;
      *)
        die "unexpected vercmp output '${arch_cmp}' comparing ${cand} against installed ${have}."
        ;;
    esac
  fi
  install_verified pacman -U --noconfirm "$pkg"
}

# Newest verified release package for THIS distro, upgrade-only. Used by
# IRLUME_UPDATE=1 when the primary lane is unavailable (outage) and a newer
# release (e.g. a security fix) already exists on GitHub.
update_from_release() {
  [ -r /etc/os-release ] || die "cannot read /etc/os-release; unsupported system."
  # shellcheck disable=SC1091
  . /etc/os-release
  family=" ${ID:-} ${ID_LIKE:-} "
  immutable_kind="$(detect_immutable_kind)"
  case "$immutable_kind" in
    nixos|steamos|transactional|abroot|readonly-usr)
      handle_non_ostree_immutable "$immutable_kind"
      ;;
    ostree)
      need curl
      need sha256sum
      need env
      need mv
      if ! command -v rpm-ostree >/dev/null 2>&1; then
        die "bootc/ostree host without rpm-ostree; update via 'sudo bootc upgrade' or rebuild your Containerfile. See https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      fi
      case "$family" in
        *" fedora "*) ;;
        *) die "rpm-ostree host (ID=${ID:-?}) has no Fedora release RPM lane; update via your image build. See https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md" ;;
      esac
      ostree_staged=0
      install_rpm_ostree_release
      if [ "$ostree_staged" -eq 1 ]; then
        say "release-lane update staged in a new rpm-ostree deployment. Reboot to activate it:"
        say "  systemctl reboot"
      else
        say "release-lane update complete."
      fi
      exit 0
      ;;
  esac
  need curl
  need sha256sum
  need env
  need mv
  case "$family" in
    *" debian "*|*" ubuntu "*) install_deb_release ;;
    *" fedora "*|*" rhel "*|*" centos "*) install_rpm_release ;;
    *" arch "*|*" archlinux "*) install_pkg_release ;;
    *) die "unrecognised distro (ID=${ID:-?}); no release-lane update available." ;;
  esac
  say "release-lane update complete."
  exit 0
}

# Does the PPA publish an installable irlume for Ubuntu series $1? Asked the way
# `irlume update` asks it: of the binary index, as a Release file outlives a
# series' packages. Exits 0 for yes, 1 for no, 2 when it cannot tell. curl -f
# uses 22 for any HTTP error; only a separately reported 404 proves the
# series absent. An error that reports no code at all fails safe the same
# way: a machine the PPA does not serve must not be left a source apt cannot
# use.
ppa_serves() {
  ppa_index="$(mktemp)"
  answer=2
  curl_status=0
  http_status=$(curl -fsS --max-time 15 -w '%{http_code}' -o "$ppa_index" \
      "https://ppa.launchpadcontent.net/${REPO}/ubuntu/dists/$1/main/binary-amd64/Packages.gz" 2>/dev/null) || curl_status=$?
  if [ "$curl_status" -eq 0 ]; then
    if gzip -t "$ppa_index" 2>/dev/null; then
      if gzip -dc "$ppa_index" | grep -qx 'Package: irlume'; then answer=0; else answer=1; fi
    fi
  elif [ "$curl_status" -eq 22 ]; then
    # A reported 404 is the PPA itself saying the series is absent. A reported
    # 429/500/503 is an outage: not proof of absence, so the PPA is still
    # tried (answer stays 2). No code reported at all proves nothing either
    # way: do not add the PPA on the chance the series is unserved, as that
    # leaves a source that fails every later apt-get update on this machine.
    if [ "$http_status" = 404 ] || [ -z "$http_status" ]; then
      answer=1
    fi
  fi
  rm -f "$ppa_index"
  ppa_index=""
  return "$answer"
}

main() {
  # The directory on_exit removes: empty, whatever the environment holds,
  # until the release lane has downloaded and verified a package.
  download_dir=""
  pkg_dir=""
  job_report=""
  fetch_result=""
  fetch_done=""
  fetch_job_report=""
  ppa_index=""
  copr_tmp=""
  copr_stage=""
  ostree_staged=0
  # Next, so every later ordinary exit runs it. A $(...) subshell does not.
  trap on_exit EXIT
  # Route signals through it too. install_verified resets dispositions only
  # in its asynchronous child with GNU env, never in this parent shell.
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # NixOS is declarative and never mutates the host from install.sh (needs no sudo).
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    early_id="$(unset ID; . /etc/os-release 2>/dev/null; printf '%s' "${ID:-}")"
    if [ "$early_id" = "nixos" ]; then
      handle_non_ostree_immutable nixos
    fi
  fi

  # Privilege: run package commands as root, via sudo when not already root.
  SUDO=""
  if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "need root: install sudo, or re-run this as root."
    SUDO="sudo"
  fi

  # Already installed? Stop before touching anything, and say how it got there.
  if command -v irlume >/dev/null 2>&1; then
    have="$(irlume --version 2>/dev/null || echo irlume)"
    where="$(command -v irlume)"
    say "already installed: ${have} via $(install_channel "$where")."
    say "Not installing. To update an existing install, run:  irlume update"
    if [ "${IRLUME_UPDATE:-}" = "1" ]; then
      # Security-update escape hatch: the distro lane may be down; pull the
      # newest verified release package instead (upgrade-only, see below).
      say "IRLUME_UPDATE=1 set; updating from the verified GitHub release lane."
      update_from_release
    elif [ "${IRLUME_FORCE:-}" = "1" ]; then
      if [ -e "$OSTREE_BOOTED" ]; then
        ostree_refuse_if_baked
      fi
      say "IRLUME_FORCE=1 set; reinstalling anyway."
    else
      say "Nothing was changed. Set IRLUME_FORCE=1 to reinstall regardless, or"
      say "IRLUME_UPDATE=1 to update from the release lane if the distro channel is down."
      exit 0
    fi
  fi

  arch="$(uname -m)"
  [ "$arch" = "x86_64" ] || die "irlume ships x86-64 packages only; '$arch' is not supported yet."
  [ -r /etc/os-release ] || die "cannot read /etc/os-release; unsupported system."
  # shellcheck disable=SC1091
  . /etc/os-release
  family=" ${ID:-} ${ID_LIKE:-} "

  # Detect immutable/image-based hosts BEFORE running any mutable package manager.
  immutable_kind="$(detect_immutable_kind)"
  case "$immutable_kind" in
    nixos|steamos|transactional|abroot|readonly-usr)
      handle_non_ostree_immutable "$immutable_kind"
      ;;
  esac

  need curl
  need sha256sum
  need env
  need mv

  # Route by distro. ID is the exact distro; ID_LIKE (folded into $family) names
  # the family for derivatives. Only real Ubuntu uses the PPA (it builds per
  # Ubuntu series); derivatives (Pop!_OS, Mint, Zorin, elementary) and Debian
  # take the checksum-verified universal .deb.
  if [ "$immutable_kind" = "ostree" ]; then
    if ! command -v rpm-ostree >/dev/null 2>&1; then
      if command -v bootc >/dev/null 2>&1; then
        die "bootc host without rpm-ostree detected; bake irlume into your bootc Containerfile (see packaging/bootc/Containerfile.example and https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md)."
      fi
      handle_non_ostree_immutable readonly-usr
    fi
    ostree_refuse_if_baked
    case "$family" in
      *" fedora "*)
        say "Fedora Atomic / Universal Blue (rpm-ostree): installing from the signed Copr repo."
        copr_rc=0
        install_copr_repo_ostree || copr_rc=$?
        if [ "$copr_rc" -eq 0 ]; then
          ostree_rc=0
          ostree_install_copr_irlume || ostree_rc=$?
          if [ "$ostree_rc" -eq 0 ]; then
            say "staged irlume from the signed Copr repo."
            ostree_staged=1
          elif [ "$ostree_rc" -eq 77 ]; then
            say "irlume is already requested in the current deployment (run 'sudo rpm-ostree upgrade' to pull newer Copr builds)."
            ostree_staged=0
          else
            warn "Copr lane unavailable (outage?); falling back to the checksum+signature-verified release RPM."
            install_rpm_ostree_release
          fi
        else
          warn "Copr lane unavailable (outage?); falling back to the checksum+signature-verified release RPM."
          install_rpm_ostree_release
        fi
        ;;
      *)
        die "rpm-ostree host (ID=${ID:-?}) is not Fedora-based; Copr builds Fedora chroots only. Build from source or a custom bootc Containerfile: https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
        ;;
    esac
  elif [ "${ID:-}" = ubuntu ]; then
    # A series the PPA does not serve must not get it added: where the PPA has no
    # Release file for it, which is 22.04's case, the source would fail every
    # later `apt update` on this machine, long after this script has finished.
    ppa_answer=0
    ppa_serves "${VERSION_CODENAME:-}" || ppa_answer=$?
    if [ "$ppa_answer" -eq 1 ]; then
      say "the PPA carries only the current Ubuntu LTS, not ${VERSION_CODENAME:-this release}; using the checksum-verified .deb."
      install_deb_release
    elif command -v add-apt-repository >/dev/null 2>&1 \
       && $SUDO add-apt-repository -y "ppa:${REPO}" 2>/dev/null \
       && $SUDO apt-get update \
       && apt_install_ppa irlume; then
      say "installed from the signed PPA."
    else
      warn "PPA path unavailable (outage or no add-apt-repository); using the checksum-verified .deb."
      install_deb_release recover
    fi
  else
    case "$family" in
      *" fedora "*|*" rhel "*|*" centos "*)
        say "Fedora family: installing from the signed Copr repo."
        if $SUDO dnf -y copr enable "${REPO}" && dnf_install_copr irlume; then
          say "installed from the signed Copr repo."
        else
          warn "Copr lane unavailable (outage?); falling back to the checksum+signature-verified release RPM."
          install_rpm_release
        fi
        ;;
      *" arch "*|*" archlinux "*)
        say "Arch: irlume ships via the AUR (it builds the signed release tag)."
        if [ "${IRLUME_RELEASE_PKG:-}" = "1" ]; then
          # pacman -U is root-safe (only makepkg/AUR helpers refuse root).
          say "IRLUME_RELEASE_PKG=1 set; installing the verified release .pkg.tar.zst (pacman -U)."
          install_pkg_release
        elif [ "$(id -u)" -eq 0 ]; then
          # AUR helpers and makepkg refuse to run as root by design.
          say "AUR builds cannot run as root. As your normal user, run:"
          say "  yay -S irlume    (or: paru -S irlume)"
          say "  or, without a helper:"
          say "  git clone https://aur.archlinux.org/irlume.git && cd irlume && makepkg -si"
          say "Nothing was changed. (Set IRLUME_RELEASE_PKG=1 for the verified release package instead.)"
          exit 0
        elif command -v yay >/dev/null 2>&1; then
          yay -S --noconfirm irlume
        elif command -v paru >/dev/null 2>&1; then
          paru -S --noconfirm irlume
        else
          say "No AUR helper found. Run:"
          say "  git clone https://aur.archlinux.org/irlume.git && cd irlume && makepkg -si"
          say "Nothing was changed."
          exit 0
        fi
        ;;
      *" debian "*|*" ubuntu "*)
        say "Debian/Ubuntu-derivative: installing the checksum-verified universal .deb."
        install_deb_release
        ;;
      *)
        die "unrecognised distro (ID=${ID:-?}). See the manual instructions at https://github.com/${REPO}#install"
        ;;
    esac
  fi

  if [ "$immutable_kind" = "ostree" ]; then
    if [ "$ostree_staged" -eq 1 ]; then
      say ""
      say "staged in a new rpm-ostree deployment. Reboot to activate it:"
      say "  systemctl reboot"
      say ""
      say "Optional packages (layer before or after reboot):"
      say "  sudo rpm-ostree install irlume-kcm               # KDE Plasma System Settings module"
      say "  sudo rpm-ostree install irlume-bitwarden-polkit  # Bitwarden biometric-unlock polkit action"
      say ""
      say "After rebooting, the daemon starts automatically via 90-irlume.preset."
      say "What is left is personal and interactive (it cannot be scripted): enroll"
      say "your face or fingerprint, arm your login password, set a recovery passphrase."
      say "One guided command walks through all of it:"
      say ""
      say "  irlume tui"
      say ""
      say "the package wired nothing into your login; auth changes only at 'login enable'."
      say "check readiness any time with:  irlume doctor"
    fi
    exit 0
  fi

  # Machine-side prep: make sure the daemon is enabled and running. The package
  # postinst does this too; this is a safety net across packaging paths.
  $SUDO systemctl enable --now irlumed.service >/dev/null 2>&1 || true

  # is-active prints the state even when it exits non-zero.
  state="$(systemctl is-active irlumed.service 2>/dev/null)" || true
  [ -n "$state" ] || state=unknown
  say ""
  if [ "$state" = active ]; then
    say "installed; the irlume daemon is active. The machine side is ready."
  else
    warn "installed, but the irlume daemon is ${state}, not active."
    warn "The machine side is not ready. See why with:"
    warn "  systemctl status irlumed.service"
    report_block
  fi
  say ""
  say "What is left is personal and interactive (it cannot be scripted): enroll"
  say "your face or fingerprint, arm your login password, set a recovery passphrase."
  say "One guided command walks through all of it:"
  say ""
  say "  irlume tui"
  say ""
  say "or step by step:"
  say "  irlume enroll                     # scan your face (IR camera) "
  say "  irlume keyring arm                # seal your login password for wallet unlock"
  say "  irlume recovery setup             # backup passphrase, so you never lock out"
  say "  sudo irlume login enable --apply  # opt-in: wire the greeter + lock screen"
  say ""
  say "the package wired nothing into your login; auth changes only at 'login enable'."
  say "check readiness any time with:  irlume doctor"
}

# Only runs once the whole script has downloaded, so a truncated pipe is a no-op.
main "$@"

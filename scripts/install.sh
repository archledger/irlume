#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# irlume one-step installer.
#
#   curl -fsSL https://raw.githubusercontent.com/archledger/irlume/main/scripts/install.sh | sh
#
# What it does, by distro:
#   Fedora                : enable the signed Copr repo, then dnf install irlume.
#                           Fedora releases ship through Copr (not GitHub
#                           release RPMs). RHEL/CentOS/Rocky/AlmaLinux are
#                           refused upfront because Copr builds Fedora chroots
#                           only.
#   Fedora Atomic / UBlue : validate and install the signed Copr .repo into
#                           /etc/yum.repos.d/ (supporting stable releases,
#                           CoreOS dotted VERSION_IDs, and Rawhide), then
#                           rpm-ostree install --idempotent irlume. Refuses
#                           layering over a bootc/ostree base image that
#                           already bakes irlume.
#   NixOS                 : prints declarative nixosModules.irlume flake
#                           instructions without mutating the system.
#   SteamOS / openSUSE    : detected upfront before sudo and mutable package
#     Atomic / Vanilla OS   managers; refuses destructive /usr writes and prints
#     / read-only /usr      systemd-sysext / transactional-update / abroot
#                           guidance instead.
#   Ubuntu                : where the PPA serves this release (the current LTS),
#                           add it, then apt install irlume. Elsewhere, or when
#                           it is down, the verified universal .deb.
#   Debian / Ubuntu deriv : download the universal .deb from the latest GitHub
#                           release, verify it, then install.
#   Arch                  : imports the pinned signing key for makepkg tag
#                           verification, then installs from the AUR (yay/paru
#                           when present; otherwise prints the gpg + makepkg
#                           steps and stops). IRLUME_RELEASE_PKG=1 opts into
#                           the verified release .pkg.tar.zst instead
#                           (pacman -U, no-downgrade).
#
# Channel fallbacks never DOWNGRADE: a release package is installed only when
# it is strictly newer than what is installed (apt / vercmp semantics), so a
# distro lane coming back online never flip-flops with the release lane.
# Already installed on Debian, Ubuntu, or Arch and the distro lane is down for
# a security update?
#   IRLUME_UPDATE=1 sh scripts/install.sh   (below) pulls the newest verified
#   release package for your distro, or reports "already current".
#   (Fedora updates ship through Copr: run `sudo dnf upgrade irlume` or
#   `sudo rpm-ostree upgrade`.)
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
OS_RELEASE_ETC="/etc/os-release"
OS_RELEASE_USR="/usr/lib/os-release"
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
# forging a signature from this exact key. Embedding the key keeps verification
# working offline-of-keyservers: release-asset verification imports it into a
# throwaway GNUPGHOME (never touching the user's keyring), and Arch AUR builds
# import it into the user's gpg keyring so makepkg can verify the signed tag.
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
  if [ -n "${arch_query_err:-}" ]; then rm -f "$arch_query_err" || true; arch_query_err=""; fi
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

# Resolve os-release per os-release(5): prefer /etc/os-release, fall back to
# /usr/lib/os-release on stateless/image-based hosts.
os_release_path() {
  if [ -r "$OS_RELEASE_ETC" ]; then
    printf '%s\n' "$OS_RELEASE_ETC"
  elif [ -r "$OS_RELEASE_USR" ]; then
    printf '%s\n' "$OS_RELEASE_USR"
  else
    return 1
  fi
}

# Match Fedora and Fedora-based derivatives (Silverblue, Kinoite, Universal
# Blue, Nobara, Ultramarine, etc.) while excluding RHEL, CentOS, Rocky,
# AlmaLinux, Oracle Linux, and other EL clones (even when their ID_LIKE
# mentions fedora), because Copr builds Fedora chroots only.
# Nobara carries ID=nobara with ID_LIKE="rhel centos fedora", so exact distro
# IDs take precedence before inspecting ID_LIKE ancestry.
is_fedora_family() {
  case "${ID:-}" in
    fedora|nobara|ultramarine|bazzite|bluefin|aurora) return 0 ;;
    rhel|centos|rocky|almalinux|ol|eurolinux|scientific|springdale|miraclelinux) return 1 ;;
  esac
  case " ${ID_LIKE:-} " in
    *" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*) return 1 ;;
    *" fedora "*) return 0 ;;
    *) return 1 ;;
  esac
}

is_el_family() {
  if is_fedora_family; then
    return 1
  fi
  case "${ID:-}" in
    rhel|centos|rocky|almalinux|ol|eurolinux|scientific|springdale|miraclelinux) return 0 ;;
  esac
  case " ${ID_LIKE:-} " in
    *" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*) return 0 ;;
    *) return 1 ;;
  esac
}

# Validate sudo credentials once before entering privileged package-manager
# branches so a cancelled or failed password prompt stops immediately instead
# of being mistaken for a PPA/Copr outage. Check `sudo -n true` first so
# passwordless NOPASSWD workflows under sudoers' default `verifypw=all` policy
# are not forced into an unnecessary password prompt by `sudo -v`.
ensure_sudo() {
  [ -n "${SUDO:-}" ] || return 0
  "$SUDO" -n true >/dev/null 2>&1 \
    || "$SUDO" -v \
    || die "sudo authentication failed; refusing to continue."
}

# Create a private temporary directory and resolve it to an absolute path
# (protecting against a relative TMPDIR or exported CDPATH). Removes the
# directory if path resolution fails.
mktemp_abs_dir() {
  abs_dir="$(mktemp -d)" || return 1
  case "$abs_dir" in
    /*) printf '%s\n' "$abs_dir" ;;
    *)
      if resolved_dir="$(CDPATH='' cd -- "$abs_dir" >/dev/null && pwd)"; then
        printf '%s\n' "$resolved_dir"
      else
        rm -rf -- "$abs_dir" 2>/dev/null || true
        return 2
      fi
      ;;
  esac
}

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

# Resolve the Fedora Copr chroot suffix (numeric major version or "rawhide")
# for both Fedora Atomic repo URLs (install_copr_repo_ostree) and mutable
# Fedora derivative chroot overrides (dnf_copr_enable). Fedora Rawhide sets
# VERSION_ID to the upcoming release number (e.g. 46) while Copr publishes
# under fedora-rawhide (indicated by REDHAT_SUPPORT_PRODUCT_VERSION or
# VERSION_ID=rawhide).
fedora_ostree_copr_chroot() {
  case "${1:-}" in
    rawhide|Rawhide|RAWHIDE)
      printf 'rawhide\n'
      return 0
      ;;
  esac
  case "${REDHAT_SUPPORT_PRODUCT_VERSION:-}" in
    rawhide|Rawhide|RAWHIDE)
      printf 'rawhide\n'
      return 0
      ;;
  esac
  fedora_ostree_major_version "${1:-}"
}

# Inspect `rpm-ostree status --json` once per run and cache both the booted
# deployment's irlume state and the target deployment's local irlume specs.
# Rules match crates/irlume-cli/src/immutable.rs:
#   - requested-local-packages and requested-local-fileoverride-packages are
#     always active layered specs (rpm-ostree leaves "packages": [] for local
#     RPM layers).
#   - requested-packages entries are filtered against "packages" when "packages"
#     is explicitly present as an array, so an inactive request after rebasing
#     onto a baked bootc image never misclassifies the host as layered.
#   - container-image-reference or an ostree-image-*/ostree-unverified-* origin
#     marks a bootc container image.
#   - target local specs for --uninstall come from the pending/staged deployment
#     when present (deployment 0 if booted is later, else the first non-booted
#     staged deployment), otherwise from the booted deployment.
load_ostree_irlume_info() {
  [ "${ostree_info_loaded:-0}" -eq 0 ] || return 0
  ostree_cached_state="unknown"
  ostree_cached_local_specs=""
  ostree_info_loaded=1
  if ! command -v rpm-ostree >/dev/null 2>&1; then
    if command -v bootc >/dev/null 2>&1; then
      ostree_cached_state="baked_bootc"
    else
      ostree_cached_state="baked_ostree"
    fi
    return 0
  fi
  ostree_json="$(rpm-ostree status --json 2>/dev/null)" || return 0
  ostree_parsed="$(printf '%s\n' "$ostree_json" | awk '
    BEGIN {
      chunk = ""
      chunk_lines = 0
      n_chunks = 0
    }
    function is_irlume_spec(v) {
      return (v == "irlume" || v == "irlume.x86_64" || v ~ /^irlume-[0-9][A-Za-z0-9._:+~^-]*$/)
    }
    function is_container_origin(v) {
      return (index(v, "ostree-image-") == 1 || index(v, "ostree-unverified-") == 1)
    }
    function is_watched_array(k) {
      return (k == "packages" || k == "requested-packages" || k == "requested-local-packages" || k == "requested-local-fileoverride-packages")
    }
    {
      chunk = chunk $0 "\n"
      if (++chunk_lines >= 64) {
        chunks[++n_chunks] = chunk
        chunk = ""
        chunk_lines = 0
      }
    }
    END {
      if (chunk_lines > 0) chunks[++n_chunks] = chunk
      while (n_chunks > 1) {
        new_n = 0
        for (k = 1; k <= n_chunks; k += 2) {
          if (k + 1 <= n_chunks) chunks[++new_n] = chunks[k] chunks[k + 1]
          else chunks[++new_n] = chunks[k]
        }
        n_chunks = new_n
      }
      buf = (n_chunks == 1) ? chunks[1] : ""
      n = length(buf)
      i = 1
      depth = 0
      in_deployments = 0
      in_dep = 0
      dep_idx = 0
      dep_booted = 0
      dep_staged = 0
      dep_container = 0
      dep_has_packages = 0
      dep_n_req = 0
      dep_n_local = 0
      found_booted = 0
      booted_idx = 0
      booted_layered = 0
      booted_container = 0
      booted_n_local = 0
      first_n_local = 0
      found_staged = 0
      staged_n_local = 0
      parse_err = 0

      while (i <= n) {
        c = substr(buf, i, 1)
        if (c == " " || c == "\t" || c == "\r" || c == "\n") {
          i++
          continue
        }
        if (c == "\"") {
          i++
          need_val = (depth == 1 || (depth == 3 && in_dep) || (depth == 4 && in_dep && stack[4] == "[" && is_watched_array(cur_key[3])))
          val = ""
          closed = 0
          seg_start = i
          while (i <= n) {
            ch = substr(buf, i, 1)
            if (ch == "\\") {
              if (need_val && i > seg_start) val = val substr(buf, seg_start, i - seg_start)
              i++
              if (i > n) { parse_err = 1; break }
              if (need_val) val = val substr(buf, i, 1)
              i++
              seg_start = i
            } else if (ch == "\"") {
              if (need_val && i > seg_start) val = val substr(buf, seg_start, i - seg_start)
              closed = 1
              i++
              break
            } else {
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
            if (depth == 3 && in_dep && stack[3] == "{") {
              if (cur_key[3] == "container-image-reference" && val != "") {
                dep_container = 1
              } else if (cur_key[3] == "origin" && is_container_origin(val)) {
                dep_container = 1
              }
            }
            if (depth == 4 && in_dep && stack[4] == "[") {
              if (cur_key[3] == "packages" && val != "") {
                dep_active_pkgs[val] = 1
              } else if (cur_key[3] == "requested-packages" && is_irlume_spec(val)) {
                dep_req_irlume[++dep_n_req] = val
              } else if ((cur_key[3] == "requested-local-packages" || cur_key[3] == "requested-local-fileoverride-packages") && is_irlume_spec(val)) {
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
            dep_idx++
            dep_booted = 0
            dep_staged = 0
            dep_container = 0
            dep_has_packages = 0
            dep_n_req = 0
            dep_n_local = 0
            delete dep_active_pkgs
            delete dep_req_irlume
            delete dep_seen_local
            delete dep_local
          }
          i++
        } else if (c == "[") {
          depth++
          stack[depth] = "["
          cur_key[depth] = ""
          if (depth == 2 && stack[1] == "{" && cur_key[1] == "deployments") {
            in_deployments = 1
          }
          if (depth == 4 && in_dep && stack[3] == "{" && cur_key[3] == "packages") {
            dep_has_packages = 1
          }
          i++
        } else if (c == "}" || c == "]") {
          if (depth <= 0) { parse_err = 1; break }
          if ((c == "}" && stack[depth] != "{") || (c == "]" && stack[depth] != "[")) {
            parse_err = 1
            break
          }
          if (depth == 3 && in_dep) {
            dep_layered = (dep_n_local > 0) ? 1 : 0
            if (!dep_layered) {
              for (k = 1; k <= dep_n_req; k++) {
                req = dep_req_irlume[k]
                if (!dep_has_packages || (req in dep_active_pkgs) || ("irlume" in dep_active_pkgs)) {
                  dep_layered = 1
                  break
                }
              }
            }
            if (dep_idx == 1) {
              first_n_local = dep_n_local
              for (k = 1; k <= dep_n_local; k++) first_local[k] = dep_local[k]
            }
            if (dep_booted && !found_booted) {
              found_booted = 1
              booted_idx = dep_idx
              booted_layered = dep_layered
              booted_container = dep_container
              booted_n_local = dep_n_local
              for (k = 1; k <= dep_n_local; k++) booted_local[k] = dep_local[k]
            } else if (!dep_booted && dep_staged && !found_staged) {
              found_staged = 1
              staged_n_local = dep_n_local
              for (k = 1; k <= dep_n_local; k++) staged_local[k] = dep_local[k]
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
          if (depth == 3 && in_dep && stack[3] == "{") {
            if (cur_key[3] == "booted" && tok == "true") dep_booted = 1
            else if (cur_key[3] == "staged" && tok == "true") dep_staged = 1
          }
          if (depth > 0 && stack[depth] == "{") cur_key[depth] = ""
        }
      }
      if (parse_err || depth != 0 || !found_booted) {
        print "STATE unknown"
      } else {
        if (booted_layered) {
          print "STATE layered"
        } else if (booted_container) {
          print "STATE baked_bootc"
        } else {
          print "STATE baked_ostree"
        }
        if (booted_idx > 1) {
          for (k = 1; k <= first_n_local; k++) print "LOCAL " first_local[k]
        } else if (found_staged) {
          for (k = 1; k <= staged_n_local; k++) print "LOCAL " staged_local[k]
        } else {
          for (k = 1; k <= booted_n_local; k++) print "LOCAL " booted_local[k]
        }
      }
    }
  ')" || return 0
  ostree_cached_state="$(printf '%s\n' "$ostree_parsed" | sed -n '1s/^STATE //p')"
  [ -n "$ostree_cached_state" ] || ostree_cached_state="unknown"
  ostree_cached_local_specs="$(printf '%s\n' "$ostree_parsed" | sed -n 's/^LOCAL //p')"
}

ostree_irlume_state() {
  load_ostree_irlume_info
  printf '%s\n' "$ostree_cached_state"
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
    # Reject INI continuation lines: libdnf/rpm-ostree ConfigParser joins any
    # non-blank, non-comment line starting with whitespace onto the previous
    # option (such as gpgkey or baseurl), even if it contains "=".
    /^[[:space:]]/ { invalid = 1; exit }
    /^\[.*\]$/ {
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
# on Fedora Atomic / Universal Blue hosts. Exits via die on malformed
# VERSION_ID, network unavailability, tampered/invalid repo content, or unsafe
# destination paths.
install_copr_repo_ostree() {
  ver="$(fedora_ostree_copr_chroot "${VERSION_ID:-}")" \
    || die "Fedora Atomic family with a VERSION_ID that is not a Fedora release number; cannot pick a Copr repository."
  need tr
  need wc
  need install
  copr_tmp="$(mktemp_abs_dir)" || die "could not create a temporary directory for the Copr repo file."
  copr_tmp_file="${copr_tmp}/irlume.repo"
  copr_url="https://copr.fedorainfracloud.org/coprs/${REPO}/repo/fedora-${ver}/archledger-irlume-fedora-${ver}.repo"
  if ! curl -fsSL --connect-timeout 15 --max-time 30 "$copr_url" -o "$copr_tmp_file" 2>/dev/null; then
    rm -rf "$copr_tmp"
    copr_tmp=""
    die "could not fetch the signed Copr .repo file for fedora-${ver} (Copr outage or unsupported Fedora release). Fedora Atomic releases ship through Copr (https://copr.fedorainfracloud.org/coprs/${REPO}/); retry once Copr is back."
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

# Stop any ephemeral GnuPG daemons (gpg-agent, keyboxd) auto-started inside a
# throwaway GNUPGHOME so they neither linger after install nor hold TMPDIR busy.
stop_throwaway_gpg() {
  if [ -n "${1:-}" ] && [ -d "$1" ] && command -v gpgconf >/dev/null 2>&1; then
    GNUPGHOME="$1" gpgconf --kill all >/dev/null 2>&1 || true
  fi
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
  fetch_partial="${d}/SHA256SUMS"
  fetch_run curl -fsSL --connect-timeout 15 --max-time 60 "${RELEASE_BASE}/SHA256SUMS" -o "${d}/SHA256SUMS" \
    || die "could not fetch SHA256SUMS from the latest release."
  fetch_partial=""

  if [ "${IRLUME_INSECURE_NO_SIG:-}" = "1" ]; then
    warn "IRLUME_INSECURE_NO_SIG=1 set: skipping GPG signature verification (HTTPS + SHA256 only)."
    return 0
  fi

  command -v gpg >/dev/null 2>&1 \
    || die "gpg is required to verify the release signature. Install gnupg, or (not recommended) set IRLUME_INSECURE_NO_SIG=1 to trust HTTPS + SHA256 only."
  fetch_partial="${d}/SHA256SUMS.asc"
  fetch_run curl -fsSL --connect-timeout 15 --max-time 60 "${RELEASE_BASE}/SHA256SUMS.asc" -o "${d}/SHA256SUMS.asc" 2>/dev/null \
    || die_verify "SHA256SUMS.asc not found for this release. Every irlume release is signed; a missing signature may mean the download was tampered with. Refusing to install."
  fetch_partial=""

  # Throwaway keyring holding only the pinned key: nothing else can sign,
  # and the user's own keyring is never read or written.
  kh="${d}/gnupg"
  mkdir -p "$kh" && chmod 700 "$kh"
  if ! printf '%s\n' "$KEY_ASC" | GNUPGHOME="$kh" gpg --batch --import >/dev/null 2>&1; then
    stop_throwaway_gpg "$kh"
    die_verify "could not import the pinned irlume key; cannot verify the release signature."
  fi
  gpg_verify_rc=0
  gpg_out="$(GNUPGHOME="$kh" gpg --batch --status-fd 1 --verify "${d}/SHA256SUMS.asc" "${d}/SHA256SUMS" 2>/dev/null)" || gpg_verify_rc=$?
  stop_throwaway_gpg "$kh"
  [ "$gpg_verify_rc" -eq 0 ] \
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
  # On a confirmed-stopped failed download (e.g. ENOSPC on /tmp), remove the
  # partial downloaded file before writing the tiny completion record so a full
  # filesystem cannot prevent publication and leak the download directory.
  if [ "$rc" -ne 0 ] && [ "${fetch_keep:-}" != keep ] && [ -n "${fetch_partial:-}" ]; then
    rm -f "$fetch_partial" 2>/dev/null || true
  fi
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

# Wait for publication by blocking directly on the background worker PID (no
# busy-wait polling). In POSIX sh (both dash and bash), wait is immediately
# interrupted by trapped HUP/INT/TERM signals so cancellation traps run without
# delay. Once read, the published record is the sole status authority.
fetch_wait() {
  fetch_wait_rc=0
  fetch_keep=""
  fetch_state=finished
  waited=0
  if [ ! -f "$1" ] && [ -n "${!-}" ]; then
    wait "${!-}" 2>/dev/null || true
    waited=1
  fi
  if [ ! -f "$1" ]; then
    fetch_keep="keep"
    return 1
  fi
  IFS=' ' read -r fetch_wait_rc fetch_keep < "$1" || {
    fetch_wait_rc=1
    fetch_keep="keep"
  }
  case "$fetch_wait_rc" in
    ''|*[!0-9]*)
      fetch_wait_rc=1
      fetch_keep="keep"
      ;;
  esac
  case "$fetch_keep" in
    keep) [ "$fetch_wait_rc" -ne 0 ] || fetch_wait_rc=1 ;;
    -) ;;
    *) fetch_keep="keep"; fetch_wait_rc=1 ;;
  esac
  if [ "$waited" -eq 0 ] && [ -n "${!-}" ]; then
    wait "${!-}" 2>/dev/null || true
  fi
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
    # wait has already reaped the direct child; exit directly into fetch_publish
    # so a failed download (e.g. ENOSPC) removes fetch_partial before any write
    # instead of calling job_capture onto the full filesystem first.
    trap '' HUP INT TERM
    exit "$command_rc"
  ) &
  command_rc=0
  fetch_wait "$fetch_command_done" "$fetch_command_report" || command_rc=$?
  if [ "$fetch_keep" != keep ]; then
    rm -f "$fetch_command_done" "$fetch_command_done.part" "$fetch_command_report" \
      "$fetch_command_child_report"
  fi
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
    stop_throwaway_gpg "${tmp}/gnupg"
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
  fetch_partial=""
  fetch_command_done=""
  fetch_command_report=""
  trap fetch_cleanup EXIT
  trap 'fetch_abort 129' HUP
  trap 'fetch_abort 130' INT
  trap 'fetch_abort 143' TERM
  if [ -z "$tmp" ]; then
    auto_tmp=1
    mk_rc=0
    tmp="$(mktemp_abs_dir)" || mk_rc=$?
    if [ "$mk_rc" -eq 2 ]; then
      die "could not resolve the temporary download directory."
    elif [ "$mk_rc" -ne 0 ]; then
      die "could not create a temporary directory for the download."
    fi
  fi
  fetch_sums "$tmp"
  # Anchored patterns: a future .sig/.sha256 sibling must never be selected
  # as "the package", and multiple matches are an error, not first-wins.
  # Anchored, asset-name-accurate patterns (must match the actual lane names:
  # irlume_0.10.0_amd64.deb, irlume-0.10.0-1-x86_64.pkg.tar.zst).
  case "$match" in
    '_amd64.deb')          re='^[0-9a-f]{64}[[:space:]]+irlume_[^/]*_amd64\.deb$' ;;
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
  fetch_partial="${tmp}/${name}"
  fetch_run curl -fSL --connect-timeout 15 --speed-limit 1024 --speed-time 60 --progress-bar "${RELEASE_BASE}/${name}" -o "${tmp}/${name}" \
    || die "download of ${name} failed."
  fetch_partial=""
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
  mk_rc=0
  download_dir="$(mktemp_abs_dir)" || mk_rc=$?
  if [ "$mk_rc" -eq 2 ]; then
    download_dir=""
    printf '\033[1;31m[irlume]\033[0m %s\n' "could not resolve the temporary download directory." >&2
    return 1
  elif [ "$mk_rc" -ne 0 ]; then
    download_dir=""
    printf '\033[1;31m[irlume]\033[0m %s\n' "could not create a temporary directory for the download." >&2
    return 1
  fi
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

apt_install_ppa() {
  if force_reinstall; then
    $SUDO apt-get install -y --reinstall "$@"
  else
    $SUDO apt-get install -y "$@"
  fi
}

# Enable the signed Copr repo via dnf. On stock Fedora, dnf auto-detects the
# chroot. On Fedora derivatives (Nobara, Ultramarine, etc., where ID != fedora),
# dnf5 copr enable otherwise queries <ID>-<ver>-x86_64 (which Copr rejects), so
# pass the explicit fedora-<ver>-x86_64 chroot when VERSION_ID maps cleanly.
dnf_copr_enable() {
  copr_ver=""
  if [ "${ID:-}" != "fedora" ]; then
    copr_ver="$(fedora_ostree_copr_chroot "${VERSION_ID:-}" 2>/dev/null || true)"
  fi
  if [ -n "$copr_ver" ]; then
    $SUDO dnf -y copr enable "${REPO}" "fedora-${copr_ver}-x86_64"
  else
    $SUDO dnf -y copr enable "${REPO}"
  fi
}

# On Fedora, `dnf reinstall` requires the exact currently installed NEVR and
# fails when Copr carries a newer build or lacks a newer local/test build.
# Under IRLUME_FORCE=1 on an existing RPM, run `dnf upgrade` first; if the
# installed EVR did not change, verify Copr actually carries that EVR before
# calling `dnf reinstall` so a newer local build is never misreported as a
# Copr outage.
dnf_install_copr() {
  if force_reinstall && rpm_installed; then
    was_installed=1
    rpm_before="$(rpm_installed_evr || true)"
    $SUDO dnf -y upgrade "$@" || return $?
    rpm_after="$(rpm_installed_evr || true)"
    if [ -n "$rpm_before" ] && [ "$rpm_after" = "$rpm_before" ]; then
      avail_evrs="$($SUDO dnf -q repoquery --available --queryformat '%{epoch}:%{version}-%{release}\n' "$@" 2>/dev/null || true)"
      if [ -n "$avail_evrs" ] && ! printf '%s\n' "$avail_evrs" | grep -qxF -- "$rpm_before"; then
        say "installed RPM ${rpm_before} is not available in Copr (newer local or test build?); refusing to downgrade."
        return 0
      fi
      $SUDO dnf -y reinstall "$@" || return $?
    fi
    did_install=1
  else
    if rpm_installed; then
      was_installed=1
    fi
    $SUDO dnf -y install "$@" || return $?
    did_install=1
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

deb_any_version_from_query() {
  printf '%s\n' "$1" \
    | awk -F '\t' 'NR == 1 && NF == 2 && $2 != "" { v = $2 } END { if (NR == 1 && v != "") print v }'
}

deb_is_broken_state() {
  case "${1:-}" in
    *" half-installed"|*" half-configured"|*" unpacked"|*" triggers-awaited"|*" triggers-pending")
      return 0
      ;;
    *) return 1 ;;
  esac
}

deb_is_held_state() {
  case "${1:-}" in
    "hold "*) return 0 ;;
    *) return 1 ;;
  esac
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
  [ -z "$have" ] || was_installed=1
  if deb_is_broken_state "$deb_status"; then
    broken_ver="$(deb_any_version_from_query "$deb_query_out")"
    if deb_is_held_state "$deb_status"; then
      die "irlume ${broken_ver:-installed} is held by apt/dpkg (${deb_status}); refusing automatic change to ${cand}. Unhold it first with: sudo apt-mark unhold irlume"
    fi
    if [ -n "$broken_ver" ]; then
      need dpkg
      broken_cmp_rc=0
      dpkg --compare-versions "$cand" lt "$broken_ver" || broken_cmp_rc=$?
      case "$broken_cmp_rc" in
        0)
          die "release .deb ${cand} is older than broken installed irlume ${broken_ver} (${deb_status}); refusing to downgrade. Repair the existing package with: sudo dpkg --configure -a && sudo apt-get install -f"
          ;;
        1) ;;
        *)
          die "dpkg --compare-versions failed comparing ${cand} against broken installed ${broken_ver}."
          ;;
      esac
    fi
  fi
  if ! should_install_deb "$cand" "$have"; then
    if force_reinstall; then
      say "release .deb ${cand} is older than the installed ${have}; refusing to downgrade."
    else
      say "release .deb ${cand} is not newer than the installed ${have}; already current."
    fi
    rm -rf "$(dirname "$deb")"
    download_dir=""
    return 0
  fi
  if deb_is_held_state "$deb_status"; then
    die "irlume ${have:-$(deb_any_version_from_query "$deb_query_out")} is held by apt/dpkg; refusing automatic upgrade to ${cand}. Unhold it first with: sudo apt-mark unhold irlume"
  fi
  if [ "$deb_recover" = "recover" ] && deb_is_broken_state "$deb_status"; then
    # Repair broken installation states non-destructively via apt-get -f
    # instead of apt-get purge so irlume-kcm, user conffiles, and
    # /var/cache/irlume stay intact.
    warn "repairing broken Debian package state (${deb_status}) non-destructively with verified .deb."
    if force_reinstall; then
      install_verified apt-get install -f -y --reinstall "$deb"
    else
      install_verified apt-get install -f -y "$deb"
    fi
  elif force_reinstall; then
    install_verified apt-get install -y --reinstall "$deb"
  else
    install_verified apt-get install -y "$deb"
  fi
  did_install=1
}

ostree_refuse_if_baked() {
  rpm_installed || return 0
  load_ostree_irlume_info
  case "$ostree_cached_state" in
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

# Layer irlume from Copr via rpm-ostree. If irlume was previously layered from a
# local RPM (regular or --force-replacefiles), atomically uninstall that local
# spec in the same transaction to migrate to Copr. Uses --unchanged-exit-77 so
# an already-requested Copr package does not falsely claim a new staged
# deployment. Returns 0 when staged, 77 when already requested, or another
# non-zero code on Copr/rpm-ostree failure.
ostree_install_copr_irlume() {
  load_ostree_irlume_info
  local_specs="$ostree_cached_local_specs"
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

# Ensure the pinned irlume release signing key is in the current user's gpg
# keyring (and up to date if its expiration was renewed) before makepkg/AUR
# helpers verify the signed git tag in PKGBUILD.
ensure_arch_signing_key() {
  need gpg
  if ! gpg --batch --list-keys "$KEY_FP" >/dev/null 2>&1; then
    say "importing the pinned irlume signing key (${KEY_FP}) for makepkg tag verification."
  fi
  printf '%s\n' "$KEY_ASC" | gpg --batch --import >/dev/null 2>&1 \
    || die "could not import the pinned irlume signing key ${KEY_FP} into your gpg keyring."
}

install_pkg_release() {
  need pacman
  need vercmp
  arch_query_rc=0
  arch_query_err="$(mktemp)" || die "could not create a temporary file for pacman query."
  case "$arch_query_err" in
    /*) ;;
    *) arch_query_err="$(pwd)/$arch_query_err" ;;
  esac
  arch_query_out="$(cd / && LC_ALL=C pacman -Q irlume 2>"$arch_query_err")" || arch_query_rc=$?
  arch_err_text="$(grep -v '^warning: ' "$arch_query_err" 2>/dev/null || true)"
  rm -f "$arch_query_err"
  arch_query_err=""
  have_pkg=""
  have=""
  if [ "$arch_query_rc" -eq 0 ]; then
    have_pkg="$(printf '%s\n' "$arch_query_out" | awk 'NR == 1 && NF == 2 { p = $1 } END { if (NR == 1 && p != "") print p; else exit 1 }')" \
      || die "could not parse installed Arch package version from pacman -Q irlume."
    have="$(printf '%s\n' "$arch_query_out" | awk 'NR == 1 && NF == 2 { v = $2 } END { if (NR == 1 && v != "") print v; else exit 1 }')" \
      || die "could not parse installed Arch package version from pacman -Q irlume."
    if [ "$have_pkg" != "irlume" ]; then
      die "installed Arch package '${have_pkg} ${have}' conflicts with release package 'irlume' (pacman -U --noconfirm cannot replace it). Remove '${have_pkg}' first (sudo pacman -R ${have_pkg}) or update via your AUR helper."
    fi
    was_installed=1
  elif [ "$arch_query_rc" -eq 1 ] && [ -z "$arch_query_out" ] \
       && [ "$arch_err_text" = "error: package 'irlume' was not found" ]; then
    have=""
  else
    die "could not query installed Arch package version via pacman -Q irlume."
  fi
  fetch_release '_x86_64.pkg.tar.zst'
  pkg="$fetch_result"
  cand="$(basename "$pkg" | sed -n 's/^irlume-\(.*\)-x86_64.pkg.tar.zst$/\1/p')"
  [ -n "$cand" ] || die "could not parse the release package filename: $(basename "$pkg")"
  if [ -n "$have" ]; then
    arch_cmp_rc=0
    arch_cmp="$(vercmp "$cand" "$have")" || arch_cmp_rc=$?
    [ "$arch_cmp_rc" -eq 0 ] || die "vercmp failed comparing ${cand} against installed ${have}."
    case "$arch_cmp" in
      1) ;;
      0)
        if ! force_reinstall; then
          say "release package ${cand} is not newer than the installed ${have}; already current."
          rm -rf "$(dirname "$pkg")"
          download_dir=""
          return 0
        fi
        ;;
      -1)
        if force_reinstall; then
          say "release package ${cand} is older than the installed ${have}; refusing to downgrade."
        else
          say "release package ${cand} is not newer than the installed ${have}; already current."
        fi
        rm -rf "$(dirname "$pkg")"
        download_dir=""
        return 0
        ;;
      *)
        die "unexpected vercmp output '${arch_cmp}' comparing ${cand} against installed ${have}."
        ;;
    esac
  fi
  install_verified pacman -U --noconfirm "$pkg"
  did_install=1
}

# Newest verified release package for THIS distro, upgrade-only. Used by
# IRLUME_UPDATE=1 when the primary lane is unavailable (outage) and a newer
# release (e.g. a security fix) already exists on GitHub.
update_from_release() {
  arch="$(uname -m)"
  [ "$arch" = "x86_64" ] || die "irlume ships x86-64 packages only; '$arch' is not supported yet."
  if [ -z "${os_release_file:-}" ]; then
    os_release_file="$(os_release_path)" || die "cannot read /etc/os-release or /usr/lib/os-release; unsupported system."
    ID=""
    ID_LIKE=""
    VERSION_ID=""
    VERSION_CODENAME=""
    REDHAT_SUPPORT_PRODUCT_VERSION=""
    # shellcheck disable=SC1090
    . "$os_release_file"
  fi
  family=" ${ID:-} ${ID_LIKE:-} "
  immutable_kind="$(detect_immutable_kind)"
  case "$immutable_kind" in
    nixos|steamos|transactional|abroot|readonly-usr)
      handle_non_ostree_immutable "$immutable_kind"
      ;;
    ostree)
      if ! command -v rpm-ostree >/dev/null 2>&1; then
        die "bootc/ostree host without rpm-ostree; update via 'sudo bootc upgrade' or rebuild your Containerfile. See https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      fi
      ostree_refuse_if_baked
      if is_fedora_family; then
        load_ostree_irlume_info
        if [ -n "$ostree_cached_local_specs" ]; then
          die "Fedora Atomic updates ship through Copr, not GitHub release RPMs. Migrate your layered local RPM to Copr with: IRLUME_FORCE=1 sh install.sh (then reboot; future updates use sudo rpm-ostree upgrade)."
        fi
        die "Fedora Atomic updates ship through Copr, not GitHub release RPMs. Run: sudo rpm-ostree upgrade (or irlume update)."
      fi
      die "rpm-ostree host (ID=${ID:-?}) is not Fedora-based; update via your image build. See https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
      ;;
  esac
  if is_fedora_family; then
    die "Fedora updates ship through Copr, not GitHub release RPMs. Run: sudo dnf upgrade irlume (or irlume update)."
  fi
  if is_el_family; then
    die "RHEL/CentOS/Rocky/AlmaLinux (ID=${ID:-?}) is not supported; Copr builds Fedora chroots only. See the manual instructions at https://github.com/${REPO}#install"
  fi
  need curl
  need sha256sum
  need env
  need mv
  case "$family" in
    *" debian "*|*" ubuntu "*)
      ensure_sudo
      install_deb_release
      ;;
    *" arch "*|*" archlinux "*)
      ensure_sudo
      install_pkg_release
      ;;
    *) die "unrecognised distro (ID=${ID:-?}); no release-lane update available." ;;
  esac
  if [ "$did_install" -eq 1 ]; then
    say "release-lane update complete."
  else
    say "Nothing was changed."
  fi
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
  ppa_index="$(mktemp)" || {
    ppa_index=""
    warn "could not create a temporary file to check the Ubuntu PPA."
    return 2
  }
  answer=2
  curl_status=0
  http_status=$(curl -fsS --connect-timeout 15 --max-time 15 -w '%{http_code}' -o "$ppa_index" \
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
  fetch_partial=""
  ppa_index=""
  arch_query_err=""
  copr_tmp=""
  copr_stage=""
  ostree_staged=0
  ostree_info_loaded=0
  ostree_cached_state=""
  ostree_cached_local_specs=""
  did_install=0
  was_installed=0
  # Next, so every later ordinary exit runs it. A $(...) subshell does not.
  trap on_exit EXIT
  # Route signals through it too. install_verified resets dispositions only
  # in its asynchronous child with GNU env, never in this parent shell.
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # Load os-release (preferring /etc/os-release, falling back to
  # /usr/lib/os-release per os-release(5)) and handle read-only non-OSTree
  # hosts (NixOS, SteamOS, openSUSE Atomic, Vanilla OS, generic read-only /usr)
  # BEFORE checking sudo or architecture, because they never mutate the host.
  os_release_file=""
  ID=""
  ID_LIKE=""
  VERSION_ID=""
  VERSION_CODENAME=""
  REDHAT_SUPPORT_PRODUCT_VERSION=""
  if os_release_file="$(os_release_path)"; then
    # shellcheck disable=SC1090
    . "$os_release_file"
  fi
  immutable_kind="$(detect_immutable_kind)"
  case "$immutable_kind" in
    nixos|steamos|transactional|abroot|readonly-usr)
      handle_non_ostree_immutable "$immutable_kind"
      ;;
  esac

  arch="$(uname -m)"
  [ "$arch" = "x86_64" ] || die "irlume ships x86-64 packages only; '$arch' is not supported yet."

  # Privilege: run package commands as root, via sudo when not already root.
  SUDO=""
  if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "need root: install sudo, or re-run this as root."
    SUDO="sudo"
  fi

  # Already installed? Stop before touching anything, and say how it got there.
  if command -v irlume >/dev/null 2>&1; then
    was_installed=1
    if [ -e "$OSTREE_BOOTED" ] && rpm_installed; then
      load_ostree_irlume_info
    fi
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

  [ -n "$os_release_file" ] || die "cannot read /etc/os-release or /usr/lib/os-release; unsupported system."
  family=" ${ID:-} ${ID_LIKE:-} "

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
    if is_fedora_family; then
      say "Fedora Atomic / Universal Blue (rpm-ostree): installing from the signed Copr repo."
      ensure_sudo
      install_copr_repo_ostree
      ostree_rc=0
      ostree_install_copr_irlume || ostree_rc=$?
      if [ "$ostree_rc" -eq 0 ]; then
        say "staged irlume from the signed Copr repo."
        ostree_staged=1
      elif [ "$ostree_rc" -eq 77 ]; then
        say "irlume is already requested in the current deployment (run 'sudo rpm-ostree upgrade' to pull newer Copr builds)."
        ostree_staged=0
      else
        die "rpm-ostree Copr install failed. Fedora Atomic releases ship through Copr (https://copr.fedorainfracloud.org/coprs/${REPO}/); retry once Copr is back or check the error above."
      fi
    else
      die "rpm-ostree host (ID=${ID:-?}) is not Fedora-based; Copr builds Fedora chroots only. Build from source or a custom bootc Containerfile: https://github.com/${REPO}/blob/main/docs/user/IMMUTABLE.md"
    fi
  elif [ "${ID:-}" = ubuntu ]; then
    # A series the PPA does not serve must not get it added: where the PPA has no
    # Release file for it, which is 22.04's case, the source would fail every
    # later `apt update` on this machine, long after this script has finished.
    ppa_answer=0
    ppa_serves "${VERSION_CODENAME:-}" || ppa_answer=$?
    ensure_sudo
    if [ "$ppa_answer" -eq 1 ]; then
      say "the PPA carries only the current Ubuntu LTS, not ${VERSION_CODENAME:-this release}; using the checksum-verified .deb."
      install_deb_release
    elif command -v add-apt-repository >/dev/null 2>&1 \
       && $SUDO add-apt-repository -y "ppa:${REPO}" \
       && $SUDO apt-get update \
       && apt_install_ppa irlume; then
      did_install=1
      say "installed from the signed PPA."
    else
      warn "PPA path unavailable (outage or no add-apt-repository); using the checksum-verified .deb."
      install_deb_release recover
    fi
  elif is_fedora_family; then
    say "Fedora family: installing from the signed Copr repo."
    ensure_sudo
    if dnf_copr_enable && dnf_install_copr irlume; then
      if [ "$did_install" -eq 1 ]; then
        say "installed from the signed Copr repo."
      fi
    else
      die "Copr install failed (outage or dnf error). Fedora releases ship through Copr (https://copr.fedorainfracloud.org/coprs/${REPO}/); retry once Copr is back or check the error above."
    fi
  elif is_el_family; then
    die "RHEL/CentOS/Rocky/AlmaLinux (ID=${ID:-?}) is not supported; Copr builds Fedora chroots only. See the manual instructions at https://github.com/${REPO}#install"
  else
    case "$family" in
      *" arch "*|*" archlinux "*)
        say "Arch: irlume ships via the AUR (it builds the signed release tag)."
        if [ "${IRLUME_RELEASE_PKG:-}" = "1" ]; then
          # pacman -U is root-safe (only makepkg/AUR helpers refuse root).
          say "IRLUME_RELEASE_PKG=1 set; installing the verified release .pkg.tar.zst (pacman -U)."
          ensure_sudo
          install_pkg_release
        elif [ "$(id -u)" -eq 0 ]; then
          # AUR helpers and makepkg refuse to run as root by design.
          say "AUR builds cannot run as root. As your normal user, run:"
          say "  gpg --keyserver keyserver.ubuntu.com --recv-keys ${KEY_FP}"
          say "  yay -S irlume    (or: paru -S irlume)"
          say "  or, without a helper:"
          say "  git clone https://aur.archlinux.org/irlume.git && cd irlume && makepkg -si"
          say "Nothing was changed. (Set IRLUME_RELEASE_PKG=1 for the verified release package instead.)"
          exit 0
        elif command -v yay >/dev/null 2>&1; then
          ensure_arch_signing_key
          yay -S --noconfirm irlume
          did_install=1
        elif command -v paru >/dev/null 2>&1; then
          ensure_arch_signing_key
          paru -S --noconfirm irlume
          did_install=1
        else
          say "No AUR helper found. Run:"
          say "  gpg --keyserver keyserver.ubuntu.com --recv-keys ${KEY_FP}"
          say "  git clone https://aur.archlinux.org/irlume.git && cd irlume && makepkg -si"
          say "Nothing was changed."
          exit 0
        fi
        ;;
      *" debian "*|*" ubuntu "*)
        say "Debian/Ubuntu-derivative: installing the checksum-verified universal .deb."
        ensure_sudo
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

  if [ "$did_install" -eq 0 ]; then
    say "Nothing was changed."
    exit 0
  fi

  # Machine-side prep: on a fresh install, ensure both socket and service units
  # are enabled and started (matching package postinstall scripts, #244). On an
  # upgrade or reinstall over an existing install, do not re-enable units an
  # administrator deliberately disabled.
  if [ "$was_installed" -eq 0 ]; then
    $SUDO systemctl enable --now irlumed.socket irlumed.service >/dev/null 2>&1 || true
  fi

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

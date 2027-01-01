#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Deploy irlume keyring-unlock + face login/lock: install the rebuilt
# daemon/PAM/CLI, load the SELinux policy that lets the greeter reach the
# daemon socket, then wire face auth into the plasmalogin login greeter AND the
# KDE lock screen.
#
# FAIL-SAFE BY DESIGN: every face line is `[success=1 default=ignore]` or
# `sufficient`, so if the daemon/TPM/face/camera ever fails, login, lock, and
# wallet all fall through to the password exactly as today. The password is
# always the floor; this cannot lock you out.
#
# Run as root:  sudo bash scripts/deploy-keyring-unlock.sh [--target-dir DIR] [--target TRIPLE]
# Revert:       sudo bash scripts/deploy-keyring-unlock.sh --revert
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PAM_GREETER="/etc/pam.d/plasmalogin"
VENDOR_GREETER="/usr/lib/pam.d/plasmalogin"
GREETER_BACKUP="${PAM_GREETER}.pre-irlume"
MARKER_VENDOR="# irlume: face-unlock wiring; delete this file to restore the vendor copy"
MARKER_BACKUP="# irlume: face-unlock wiring; backup saved at ${GREETER_BACKUP}"

# KDE lock screen rides the non-interactive `kde-fingerprint` parallel stack
# (kscreenlocker starts it the moment the screen appears) so face unlock needs
# no key press and never touches pam_unix/faillock. Plain verify with `wait`:
# the wallet is already open in-session, so no unseal is needed.
PAM_LOCK="/etc/pam.d/kde-fingerprint"
LOCK_STANZA="auth        sufficient    pam_irlume.so wait"
LOCK_BACKUP="${PAM_LOCK}.pre-irlume"
LOCK_MARKER="# irlume: lock-screen wiring; backup saved at ${LOCK_BACKUP}"

SELINUX_DIR="$REPO/packaging/selinux"
SELINUX_PP="$SELINUX_DIR/irlume.pp"
SELINUX_STATE_DIR="/var/lib/irlume"
SELINUX_OWNED_MARKER="${SELINUX_STATE_DIR}/.deploy-keyring-unlock-selinux-owned"

ACTION="deploy"
CLI_TARGET_DIR=""
CLI_TARGET=""
usage() {
    echo "usage: $0 [--revert | [--target-dir DIR] [--target TRIPLE]]" >&2
    exit 2
}
if [[ $# -eq 1 && "$1" == "--revert" ]]; then
    ACTION="revert"
elif [[ $# -gt 0 ]]; then
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --target-dir)
                [[ $# -ge 2 && -n "$2" ]] || usage
                CLI_TARGET_DIR="$2"
                shift 2
                ;;
            --target)
                [[ $# -ge 2 && -n "$2" ]] || usage
                CLI_TARGET="$2"
                shift 2
                ;;
            *)
                usage
                ;;
        esac
    done
fi

[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }

WORK_DIR=""
TEMP_FILES=()
cleanup() {
    if (( ${#TEMP_FILES[@]} )); then
        rm -f -- "${TEMP_FILES[@]}"
    fi
    if [[ -n "${WORK_DIR:-}" && -d "$WORK_DIR" ]]; then
        rm -rf -- "$WORK_DIR"
    fi
}
trap cleanup EXIT
WORK_DIR="$(mktemp -d)"
chmod 0700 "$WORK_DIR"

make_staged_file() {
    local _var="$1" _f
    _f="$(mktemp "$WORK_DIR/stage.XXXXXX")"
    printf -v "$_var" '%s' "$_f"
}

refuse_unsafe_path() {
    local p="$1"
    if [[ -L "$p" ]]; then
        echo "ERROR: refusing symlink at $p" >&2
        exit 1
    fi
    if [[ -e "$p" && ! -f "$p" ]]; then
        echo "ERROR: refusing non-regular file at $p" >&2
        exit 1
    fi
}

# Verify a single existing directory is real (not a symlink), owned by root, and
# neither group-writable nor world-writable ((mode & 0022) == 0).
verify_single_trusted_dir() {
    local dir="$1" label="${2:-$1}" uid="" mode_oct="" mode_val=0
    if [[ -L "$dir" || ! -d "$dir" ]]; then
        echo "ERROR: refusing symlink or non-directory at $dir (required for $label)" >&2
        exit 1
    fi
    uid="$(stat -c %u -- "$dir")" || {
        echo "ERROR: failed to stat owner of $dir" >&2
        exit 1
    }
    mode_oct="$(stat -c %a -- "$dir")" || {
        echo "ERROR: failed to stat mode of $dir" >&2
        exit 1
    }
    mode_val=$((8#$mode_oct))
    if (( uid != 0 )); then
        echo "ERROR: refusing non-root-owned directory $dir (uid $uid, mode $mode_oct; required for $label)" >&2
        exit 1
    fi
    if (( (mode_val & 0022) != 0 )); then
        cat >&2 <<EOF
ERROR: refusing group-writable or world-writable directory $dir (mode $mode_oct, uid $uid; required for $label).
A non-root group member (for example 'staff' where /usr/local is 2775 root:staff) could replace root-executed binaries or privileged configuration (local privilege escalation).
Tighten ownership/mode to root-only (e.g. 'chown root:root "$dir" && chmod 0755 "$dir"') before re-running.
EOF
        exit 1
    fi
}

# Walk every existing ancestor component from / down to target_dir and verify
# none is a symlink, non-root-owned, or group/world-writable.
verify_trusted_dir_chain() {
    local target="$1" cur="" part=""
    local -a parts=()
    while [[ "$target" != "/" && "$target" == */ ]]; do
        target="${target%/}"
    done
    if [[ "$target" != /* ]]; then
        echo "ERROR: expected absolute path for ancestor validation: $target" >&2
        exit 1
    fi
    verify_single_trusted_dir "/" "$target"
    IFS='/' read -r -a parts <<< "${target#/}"
    for part in "${parts[@]}"; do
        [[ -n "$part" ]] || continue
        cur="${cur}/${part}"
        if [[ ! -e "$cur" && ! -L "$cur" ]]; then
            break
        fi
        verify_single_trusted_dir "$cur" "$target"
    done
}

# Walk every ancestor component of a system library directory (such as a PAM
# module directory) from / down to target. Allows legitimate merged-usr
# root-owned symlinks on intermediate components (for example /usr/lib64 -> lib
# or /lib -> usr/lib), verifying both the symlink owner (uid 0) and its resolved
# target chain via verify_trusted_dir_chain. Always requires the leaf directory
# itself to be a real non-symlink root-owned directory with (mode & 0022) == 0.
verify_trusted_lib_dir_chain() {
    local target="$1" label="${2:-$1}" cur="" part="" link_uid="" resolved=""
    local -a parts=()
    while [[ "$target" != "/" && "$target" == */ ]]; do
        target="${target%/}"
    done
    if [[ -z "$target" || "$target" != /* ]]; then
        echo "ERROR: expected absolute library directory path: $target" >&2
        exit 1
    fi
    verify_single_trusted_dir "/" "$label"
    IFS='/' read -r -a parts <<< "${target#/}"
    local i=0 last=$(( ${#parts[@]} - 1 ))
    for (( i = 0; i < ${#parts[@]}; i++ )); do
        part="${parts[$i]}"
        [[ -n "$part" ]] || continue
        cur="${cur}/${part}"
        if [[ -L "$cur" ]]; then
            if (( i == last )); then
                echo "ERROR: refusing symlink at $cur (required for $label)" >&2
                exit 1
            fi
            link_uid="$(stat -c %u -- "$cur")" || {
                echo "ERROR: failed to stat symlink owner of $cur" >&2
                exit 1
            }
            if (( link_uid != 0 )); then
                echo "ERROR: refusing non-root-owned symlink $cur (uid $link_uid; required for $label)" >&2
                exit 1
            fi
            if ! resolved="$(realpath -e -- "$cur")"; then
                echo "ERROR: refusing broken symlink $cur (required for $label)" >&2
                exit 1
            fi
            verify_trusted_dir_chain "$resolved" "$label"
        else
            verify_single_trusted_dir "$cur" "$label"
        fi
    done
    if ! resolved="$(realpath -e -- "$target")"; then
        echo "ERROR: failed to resolve library directory $target" >&2
        exit 1
    fi
    verify_trusted_dir_chain "$resolved" "$label"
}

# Refuse non-root-owned or group/world-writable live PAM / backup files.
verify_safe_pam_file() {
    local p="$1" uid="" mode_oct="" mode_val=0
    refuse_unsafe_path "$p"
    [[ -f "$p" ]] || return 0
    uid="$(stat -c %u -- "$p")" || {
        echo "ERROR: failed to stat owner of $p" >&2
        exit 1
    }
    mode_oct="$(stat -c %a -- "$p")" || {
        echo "ERROR: failed to stat mode of $p" >&2
        exit 1
    }
    mode_val=$((8#$mode_oct))
    if (( uid != 0 )); then
        echo "ERROR: refusing non-root-owned PAM file $p (uid $uid, mode $mode_oct)" >&2
        exit 1
    fi
    if (( (mode_val & 0022) != 0 )); then
        echo "ERROR: refusing group-writable or world-writable PAM file $p (mode $mode_oct, uid $uid)" >&2
        exit 1
    fi
}

# Create missing components of a trusted directory chain at the requested mode
# (default 0755) owned by root:root, re-verifying every component along the way.
ensure_trusted_dir() {
    local target="$1" mode="${2:-0755}" cur="" part=""
    local -a parts=()
    while [[ "$target" != "/" && "$target" == */ ]]; do
        target="${target%/}"
    done
    verify_trusted_dir_chain "$target"
    IFS='/' read -r -a parts <<< "${target#/}"
    for part in "${parts[@]}"; do
        [[ -n "$part" ]] || continue
        cur="${cur}/${part}"
        if [[ ! -e "$cur" && ! -L "$cur" ]]; then
            if [[ "$cur" == "$target" ]]; then
                install -d -m "$mode" -o root -g root -- "$cur"
            else
                install -d -m 0755 -o root -g root -- "$cur"
            fi
        fi
        verify_single_trusted_dir "$cur" "$target"
    done
}

# Synchronize a regular file or directory to storage using O_NOFOLLOW when
# Python is available, falling back to GNU coreutils `sync -- <path>`.
fsync_path() {
    local target="$1"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$target" <<'PY'
import os
import sys

path = sys.argv[1]
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
    elif command -v sync >/dev/null 2>&1; then
        sync -- "$target"
    else
        echo "ERROR: neither python3 nor sync is available to fsync $target" >&2
        exit 1
    fi
}

# Atomically publish a staged file into its destination directory:
# create temp file in destination dir, copy complete bytes, set mode/ownership,
# preserve SELinux context when enabled, fsync file, atomic mv -fT, fsync dir.
atomic_publish_file() {
    local src="$1" dst="$2" mode="${3:-0644}"
    local dst_dir="" base="" tmp=""
    refuse_unsafe_path "$dst"
    dst_dir="$(dirname "$dst")"
    base="$(basename "$dst")"
    verify_single_trusted_dir "$dst_dir" "$dst"
    tmp="$(mktemp "$dst_dir/.${base}.irlume-tmp.XXXXXX")"
    TEMP_FILES+=("$tmp")
    cp -- "$src" "$tmp"
    chmod "$mode" "$tmp"
    chown root:root "$tmp"
    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
        if command -v chcon >/dev/null 2>&1; then
            if [[ -f "$dst" ]]; then
                chcon --reference="$dst" -- "$tmp" 2>/dev/null || true
            else
                chcon --reference="$dst_dir" -- "$tmp" 2>/dev/null || true
            fi
        fi
    fi
    fsync_path "$tmp"
    mv -fT -- "$tmp" "$dst"
    unset 'TEMP_FILES[${#TEMP_FILES[@]}-1]'
    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
        if command -v restorecon >/dev/null 2>&1; then
            restorecon -- "$dst" 2>/dev/null || true
        fi
    fi
    fsync_path "$dst_dir"
}

# Verify a candidate Cargo config file and its containing directories are not
# symlinked, group/world-writable, under shared temp roots, or owned by an
# untrusted uid. Fails closed for in-repo configs (is_repo=1); skips untrusted
# ancestor/CARGO_HOME configs (is_repo=0) with a warning on stderr.
check_trusted_cargo_config() {
    local parent="$1" cargo_dir="$2" cfg="$3" is_repo="${4:-0}" repo_uid="$5"
    local p="" uid="" mode_oct="" mode_val=0 reason=""
    if (( ! is_repo )); then
        if [[ "$parent" == "/tmp" || "$parent" == "/var/tmp" || "$parent" == "/dev/shm" ]]; then
            reason="shared temporary ancestor $parent"
        fi
    fi
    if [[ -z "$reason" && -n "$parent" ]]; then
        if [[ -L "$parent" || ! -d "$parent" ]]; then
            reason="symlink or non-directory $parent"
        else
            uid="$(stat -c %u -- "$parent" 2>/dev/null || echo "")"
            mode_oct="$(stat -c %a -- "$parent" 2>/dev/null || echo "")"
            if [[ -z "$uid" || -z "$mode_oct" ]]; then
                reason="unstatable $parent"
            else
                mode_val=$((8#$mode_oct))
                if (( (mode_val & 0022) != 0 )); then
                    reason="group/world-writable $parent (mode $mode_oct)"
                elif (( uid != 0 && uid != repo_uid )); then
                    reason="untrusted owner uid $uid on $parent"
                fi
            fi
        fi
    fi
    if [[ -z "$reason" ]]; then
        for p in "$cargo_dir" "$cfg"; do
            if [[ "$p" == "$cargo_dir" ]]; then
                if [[ -L "$p" || ! -d "$p" ]]; then
                    reason="symlink or non-directory $p"
                    break
                fi
            else
                if [[ -L "$p" || ! -f "$p" ]]; then
                    reason="symlink or non-regular file $p"
                    break
                fi
            fi
            uid="$(stat -c %u -- "$p" 2>/dev/null || echo "")"
            mode_oct="$(stat -c %a -- "$p" 2>/dev/null || echo "")"
            if [[ -z "$uid" || -z "$mode_oct" ]]; then
                reason="unstatable $p"
                break
            fi
            mode_val=$((8#$mode_oct))
            if (( (mode_val & 0022) != 0 )); then
                reason="group/world-writable $p (mode $mode_oct)"
                break
            fi
            if (( uid != 0 && uid != repo_uid )); then
                reason="untrusted owner uid $uid on $p"
                break
            fi
        done
    fi
    if [[ -n "$reason" ]]; then
        if (( is_repo )); then
            echo "ERROR: refusing untrusted in-repo Cargo config $cfg ($reason)" >&2
            exit 1
        fi
        echo "skipping untrusted ancestor Cargo config $cfg ($reason)" >&2
        return 1
    fi
    return 0
}

# Parse [build] target-dir and target from a Cargo config file.
parse_cargo_config_file() {
    local cfg="$1" out="" line=""
    CFG_TARGET_DIR=""
    CFG_BUILD_TARGET=""
    CFG_MULTI_TARGET=0
    [[ -f "$cfg" ]] || return 0
    if [[ ! -r "$cfg" ]]; then
        echo "ERROR: unreadable Cargo config: $cfg" >&2
        exit 1
    fi
    if ! out="$(awk -v sq="'" '
        BEGIN {
            in_root = 1
            in_build = 0
        }
        function trim(s) {
            sub(/^[ \t\r]+/, "", s)
            sub(/[ \t\r]+$/, "", s)
            return s
        }
        function strip_comment(s,   i, n, c, in_s, in_d, esc) {
            n = length(s)
            in_s = 0; in_d = 0; esc = 0
            for (i = 1; i <= n; i++) {
                c = substr(s, i, 1)
                if (in_d) {
                    if (esc) { esc = 0; continue }
                    if (c == "\\") { esc = 1; continue }
                    if (c == "\"") { in_d = 0 }
                } else if (in_s) {
                    if (c == sq) { in_s = 0 }
                } else {
                    if (c == "\"") { in_d = 1 }
                    else if (c == sq) { in_s = 1 }
                    else if (c == "#") { return substr(s, 1, i - 1) }
                }
            }
            return s
        }
        function parse_string(s,   n, q, i, c, esc, out) {
            s = trim(s)
            n = length(s)
            if (n < 2) return ""
            q = substr(s, 1, 1)
            if ((q != "\"" && q != sq) || substr(s, n, 1) != q) return ""
            if (n >= 3 && substr(s, 1, 3) == q q q) return ""
            if (q == sq) {
                out = substr(s, 2, n - 2)
                if (index(out, sq) > 0) return ""
                return out
            }
            out = ""
            esc = 0
            for (i = 2; i < n; i++) {
                c = substr(s, i, 1)
                if (esc) {
                    if (c == "\"" || c == "\\") {
                        out = out c
                    } else {
                        return ""
                    }
                    esc = 0
                } else if (c == "\\") {
                    esc = 1
                } else if (c == "\"") {
                    return ""
                } else {
                    out = out c
                }
            }
            if (esc) return ""
            return out
        }
        {
            line = trim(strip_comment($0))
            if (line == "") next
            if (substr(line, 1, 1) == "[") {
                in_root = 0
                in_build = (line ~ /^\[[ \t]*build[ \t]*\]$/) ? 1 : 0
                next
            }
            if (in_root) {
                if (line ~ /^build[ \t]*\.[ \t]*(target-dir|target)[ \t]*=/ || line ~ /^build[ \t]*=[ \t]*\{/) {
                    print "ERR:unsupported top-level build.* or inline build table syntax"
                    exit 2
                }
                next
            }
            if (!in_build) next
            if (match(line, /^(target-dir|target)[ \t]*=/)) {
                key = trim(substr(line, 1, RLENGTH - 1))
                val = trim(substr(line, RLENGTH + 1))
                if (key == "target-dir") {
                    parsed = parse_string(val)
                    if (parsed == "") {
                        print "ERR:malformed target-dir"
                        exit 2
                    }
                    print "TARGET_DIR:" parsed
                } else if (key == "target") {
                    if (substr(val, 1, 1) == "[") {
                        if (substr(val, length(val), 1) != "]") {
                            print "ERR:multiline or malformed target array"
                            exit 2
                        }
                        inner = trim(substr(val, 2, length(val) - 2))
                        if (inner == "") next
                        sub(/,[ \t]*$/, "", inner)
                        if (index(inner, ",") > 0) {
                            print "MULTI_TARGET:1"
                        } else {
                            parsed = parse_string(inner)
                            if (parsed == "") {
                                print "ERR:malformed target array entry"
                                exit 2
                            }
                            print "TARGET:" parsed
                        }
                    } else {
                        parsed = parse_string(val)
                        if (parsed == "") {
                            print "ERR:malformed target"
                            exit 2
                        }
                        print "TARGET:" parsed
                    }
                }
            }
        }
    ' "$cfg")"; then
        echo "ERROR: failed to parse [build] settings in $cfg ($out); pass --target-dir / --target explicitly" >&2
        exit 1
    fi
    while IFS= read -r line; do
        case "$line" in
            TARGET_DIR:*) CFG_TARGET_DIR="${line#TARGET_DIR:}" ;;
            TARGET:*) CFG_BUILD_TARGET="${line#TARGET:}" ;;
            MULTI_TARGET:*) CFG_MULTI_TARGET=1 ;;
        esac
    done <<< "$out"
}

resolve_cargo_release_dir() {
    local target_dir="" target_triple="" multi_target=0
    local walk="$REPO" cfg="" base_dir="" base_parent="" candidate="" triple=""
    local repo_uid="" is_repo=0
    local -a triple_hits=()

    repo_uid="$(stat -c %u -- "$REPO")" || {
        echo "ERROR: failed to stat owner of $REPO" >&2
        exit 1
    }

    if [[ -n "$CLI_TARGET_DIR" ]]; then
        target_dir="$CLI_TARGET_DIR"
    elif [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
        target_dir="$CARGO_TARGET_DIR"
    fi
    if [[ -n "$CLI_TARGET" ]]; then
        target_triple="$CLI_TARGET"
    elif [[ -n "${CARGO_BUILD_TARGET:-}" ]]; then
        target_triple="$CARGO_BUILD_TARGET"
    fi

    if [[ -z "$target_dir" || ( -z "$target_triple" && "$multi_target" -eq 0 ) ]]; then
        while :; do
            is_repo=0
            [[ "$walk" == "$REPO" ]] && is_repo=1
            if [[ -L "$walk/.cargo" ]]; then
                if (( is_repo )); then
                    echo "ERROR: refusing symlinked in-repo Cargo config dir $walk/.cargo" >&2
                    exit 1
                fi
                echo "skipping symlinked ancestor Cargo config dir $walk/.cargo" >&2
            elif [[ -d "$walk/.cargo" ]]; then
                for cfg in "$walk/.cargo/config" "$walk/.cargo/config.toml"; do
                    if [[ -e "$cfg" || -L "$cfg" ]]; then
                        if ! check_trusted_cargo_config "$walk" "$walk/.cargo" "$cfg" "$is_repo" "$repo_uid"; then
                            break
                        fi
                        parse_cargo_config_file "$cfg"
                        if [[ -z "$target_dir" && -n "$CFG_TARGET_DIR" ]]; then
                            if [[ "$CFG_TARGET_DIR" == /* ]]; then
                                target_dir="$CFG_TARGET_DIR"
                            else
                                target_dir="$walk/$CFG_TARGET_DIR"
                            fi
                        fi
                        if [[ -z "$target_triple" && "$multi_target" -eq 0 ]]; then
                            if (( CFG_MULTI_TARGET )); then
                                multi_target=1
                            elif [[ -n "$CFG_BUILD_TARGET" ]]; then
                                target_triple="$CFG_BUILD_TARGET"
                            fi
                        fi
                        break
                    fi
                done
            fi
            if [[ -n "$target_dir" && ( -n "$target_triple" || "$multi_target" -ne 0 ) ]]; then
                break
            fi
            [[ "$walk" == "/" ]] && break
            walk="$(dirname "$walk")"
        done
    fi

    if [[ -z "$target_dir" || ( -z "$target_triple" && "$multi_target" -eq 0 ) ]]; then
        base_dir="${CARGO_HOME:-${HOME:+${HOME}/.cargo}}"
        if [[ -n "$base_dir" ]]; then
            while [[ "$base_dir" != "/" && "$base_dir" == */ ]]; do
                base_dir="${base_dir%/}"
            done
            if [[ -L "$base_dir" ]]; then
                echo "skipping symlinked CARGO_HOME directory $base_dir" >&2
            elif [[ -d "$base_dir" ]]; then
                base_parent="$(dirname "$base_dir")"
                for cfg in "$base_dir/config" "$base_dir/config.toml"; do
                    if [[ -e "$cfg" || -L "$cfg" ]]; then
                        if ! check_trusted_cargo_config "$base_parent" "$base_dir" "$cfg" 0 "$repo_uid"; then
                            break
                        fi
                        parse_cargo_config_file "$cfg"
                        if [[ -z "$target_dir" && -n "$CFG_TARGET_DIR" ]]; then
                            if [[ "$CFG_TARGET_DIR" == /* ]]; then
                                target_dir="$CFG_TARGET_DIR"
                            else
                                target_dir="$base_parent/$CFG_TARGET_DIR"
                            fi
                        fi
                        if [[ -z "$target_triple" && "$multi_target" -eq 0 ]]; then
                            if (( CFG_MULTI_TARGET )); then
                                multi_target=1
                            elif [[ -n "$CFG_BUILD_TARGET" ]]; then
                                target_triple="$CFG_BUILD_TARGET"
                            fi
                        fi
                        break
                    fi
                done
            fi
        fi
    fi

    if [[ -z "$target_dir" ]]; then
        target_dir="$REPO/target"
    elif [[ "$target_dir" != /* ]]; then
        target_dir="$PWD/$target_dir"
    fi
    target_dir="${target_dir%/}"
    [[ -n "$target_dir" ]] || target_dir="/"

    if (( multi_target )) && [[ -z "$target_triple" ]]; then
        echo "ERROR: Cargo config specifies multiple [build].target triples; pass --target <triple> or CARGO_BUILD_TARGET=<triple>" >&2
        exit 1
    fi
    if [[ -n "$target_triple" ]]; then
        if [[ "$target_triple" == "." || "$target_triple" == ".." || ! "$target_triple" =~ ^[A-Za-z0-9._-]+$ ]]; then
            echo "ERROR: invalid Cargo target triple '$target_triple'" >&2
            exit 1
        fi
        CARGO_RELEASE_DIR="$target_dir/$target_triple/release"
        return 0
    fi

    for candidate in "$target_dir"/*/release/irlumed; do
        [[ -e "$candidate" || -L "$candidate" ]] || continue
        triple="$(basename "$(dirname "$(dirname "$candidate")")")"
        triple_hits+=("$triple")
    done
    if (( ${#triple_hits[@]} > 0 )); then
        if [[ -e "$target_dir/release/irlumed" || -L "$target_dir/release/irlumed" ]]; then
            echo "ERROR: ambiguous Cargo release artifacts in both $target_dir/release and target triple(s) (${triple_hits[*]}); pass --target <triple> or CARGO_BUILD_TARGET=<triple>, or remove stale artifacts" >&2
            exit 1
        fi
        echo "ERROR: missing $target_dir/release/irlumed; found target-specific artifacts for (${triple_hits[*]}); pass --target <triple> or CARGO_BUILD_TARGET=<triple>" >&2
        exit 1
    fi
    CARGO_RELEASE_DIR="$target_dir/release"
}

# Match an active (non-comment) PAM directive whose module-path field resolves
# to pam_irlume.so. Honors backslash-newline continuations, `#` comments,
# bracketed control groups, and skips @include / include / substack lines.
pam_has_active_module() {
    local file="$1" want_type="${2:-}" want_arg="${3:-}"
    [[ -f "$file" ]] || return 1
    awk -v want_type="$want_type" -v want_arg="$want_arg" '
        function strip_brackets(s) {
            if (substr(s, 1, 1) == "[" && substr(s, length(s), 1) == "]") {
                return substr(s, 2, length(s) - 2)
            }
            return s
        }
        function next_token(s,   c, i, n, esc) {
            sub(/^[ \t]+/, "", s)
            if (s == "") {
                tok = ""
                rest = ""
                return 0
            }
            if (substr(s, 1, 1) == "[") {
                n = length(s)
                esc = 0
                for (i = 2; i <= n; i++) {
                    c = substr(s, i, 1)
                    if (esc) {
                        esc = 0
                        continue
                    }
                    if (c == "\\") {
                        esc = 1
                        continue
                    }
                    if (c == "]") {
                        tok = substr(s, 1, i)
                        rest = substr(s, i + 1)
                        return 1
                    }
                }
                tok = s
                rest = ""
                return 1
            }
            if (match(s, /^[^ \t]+/)) {
                tok = substr(s, 1, RLENGTH)
                rest = substr(s, RLENGTH + 1)
                return 1
            }
            tok = ""
            rest = ""
            return 0
        }
        function check_line(raw,   line, mtype, ctrl, mod, args, base, a) {
            line = raw
            sub(/\r$/, "", line)
            sub(/#.*/, "", line)
            sub(/^[ \t]+/, "", line)
            sub(/[ \t]+$/, "", line)
            if (line == "" || substr(line, 1, 1) == "@") return 0
            if (!next_token(line)) return 0
            mtype = tok
            sub(/^-/, "", mtype)
            if (mtype != "auth" && mtype != "account" && mtype != "password" && mtype != "session") return 0
            if (want_type != "" && mtype != want_type) return 0
            if (!next_token(rest)) return 0
            ctrl = strip_brackets(tok)
            if (ctrl == "include" || ctrl == "substack") return 0
            if (!next_token(rest)) return 0
            mod = tok
            base = mod
            sub(/^.*\//, "", base)
            if (base != "pam_irlume.so") return 0
            if (want_arg == "") return 1
            args = rest
            while (next_token(args)) {
                a = strip_brackets(tok)
                if (a == want_arg) return 1
                args = rest
            }
            return 0
        }
        {
            raw = $0
            sub(/\r$/, "", raw)
            if (cont == 0) {
                if (raw ~ /^[ \t]*#/) next
                acc = raw
            } else {
                acc = acc " " raw
            }
            sub(/#.*/, "", acc)
            if (sub(/\\$/, "", acc)) {
                cont = 1
                next
            }
            cont = 0
            if (check_line(acc)) {
                found = 1
                exit 0
            }
        }
        END {
            if (!found && cont) {
                if (check_line(acc)) found = 1
            }
            exit (found ? 0 : 1)
        }
    ' "$file"
}

# Inspect PAM_LOCK for this script's lock-screen ownership marker on line 1.
# Sets HAS_LOCK_MARKER=0|1 and HAS_ANY_LOCK_MARKER=0|1.
inspect_lock_markers() {
    local file="$1" first_line="" body_tmp=""
    HAS_LOCK_MARKER=0
    HAS_ANY_LOCK_MARKER=0
    [[ -f "$file" ]] || return 0
    grep -Fq "irlume: lock-screen wiring" "$file" && HAS_ANY_LOCK_MARKER=1
    IFS= read -r first_line < "$file" || first_line=""
    make_staged_file body_tmp
    tail -n +2 "$file" > "$body_tmp"
    if grep -Fq "irlume: lock-screen wiring" "$body_tmp"; then
        HAS_ANY_LOCK_MARKER=1
        return 0
    fi
    if [[ "$first_line" == "$LOCK_MARKER" ]]; then
        HAS_LOCK_MARKER=1
    fi
}

snapshot_path_state() {
    local target="$1" name="$2"
    refuse_unsafe_path "$target"
    if [[ -f "$target" ]]; then
        printf 'present\n' > "$WORK_DIR/${name}.state"
        cp -- "$target" "$WORK_DIR/${name}.data"
    else
        printf 'absent\n' > "$WORK_DIR/${name}.state"
    fi
}

verify_snapshot_unchanged() {
    local target="$1" name="$2" recorded=""
    refuse_unsafe_path "$target"
    IFS= read -r recorded < "$WORK_DIR/${name}.state" || recorded=""
    if [[ "$recorded" == "present" ]]; then
        if [[ ! -f "$target" ]] || ! cmp -s "$WORK_DIR/${name}.data" "$target"; then
            echo "ERROR: $target changed between preflight and commit; refusing to overwrite concurrent edits." >&2
            exit 1
        fi
    elif [[ "$recorded" == "absent" ]]; then
        if [[ -e "$target" || -L "$target" ]]; then
            echo "ERROR: $target appeared between preflight and commit; refusing to overwrite concurrent changes." >&2
            exit 1
        fi
    else
        echo "ERROR: missing preflight snapshot for $target" >&2
        exit 1
    fi
}

# Inspect PAM_GREETER's marker header on line 1 (and detect duplicate markers
# on later lines). Sets:
#   HAS_MARKER_VENDOR=0|1
#   HAS_MARKER_BACKUP=0|1
#   HAS_ANY_MARKER=0|1
#   VENDOR_BODY_SHA=""|<64 lowercase hex>
inspect_greeter_markers() {
    local file="$1" first_line="" cand_sha="" body_tmp=""
    HAS_MARKER_VENDOR=0
    HAS_MARKER_BACKUP=0
    HAS_ANY_MARKER=0
    VENDOR_BODY_SHA=""
    [[ -f "$file" ]] || return 0
    grep -Fq "irlume: face-unlock wiring" "$file" && HAS_ANY_MARKER=1
    IFS= read -r first_line < "$file" || first_line=""
    make_staged_file body_tmp
    tail -n +2 "$file" > "$body_tmp"
    if grep -Fq "irlume: face-unlock wiring" "$body_tmp"; then
        # Marker appears outside line 1; treat as unrecognized/drifted.
        HAS_ANY_MARKER=1
        return 0
    fi
    if [[ "$first_line" == "$MARKER_BACKUP" ]]; then
        HAS_MARKER_BACKUP=1
    elif [[ "$first_line" == "$MARKER_VENDOR" ]]; then
        HAS_MARKER_VENDOR=1
    elif [[ "$first_line" == "${MARKER_VENDOR}; body-sha256="* ]]; then
        cand_sha="${first_line#"${MARKER_VENDOR}; body-sha256="}"
        if [[ "$cand_sha" =~ ^[0-9a-f]{64}$ ]]; then
            HAS_MARKER_VENDOR=1
            VENDOR_BODY_SHA="$cand_sha"
        fi
    fi
}

render_greeter() {
    local source_file="$1" marker="$2" out_file="$3" with_hash="${4:-0}" legacy="${5:-0}"
    local body_file="" body_sha=""
    make_staged_file body_file
    awk -v service="$(basename "$PAM_GREETER")" -v legacy="$legacy" '
        /^-?auth[[:space:]]/ && !bdone {
            print "auth        optional      pam_irlume.so begin reseal service=" service
            bdone=1
        }
        /^auth[[:space:]]+substack[[:space:]]+password-auth/ && !adone {
            if (legacy == 1) {
                print "auth     [success=1 default=ignore]   pam_irlume.so unseal defer_wallet"
            } else {
                print "auth     [success=1 default=ignore]   pam_irlume.so unseal ondemand defer_wallet"
            }
            print                                              # the substack password-auth line
            # Landing target for the success=1 jump. A numeric jump does NOT
            # itself authenticate; without an explicit success here the face
            # path falls off the end of the auth stack (kwallet auth returns
            # IGNORE, postlogin has no auth lines) and PAM defaults to
            # PAM_PERM_DENIED. optional pam_permit supplies that success and
            # is safe: it cannot override a prior password FAILURE (which sets
            # a negative impression first). Tagged with `# irlume-landing` so
            # `irlume login disable` / `uninstall` strips our landing cleanly.
            if (legacy == 1) {
                print "auth        optional      pam_permit.so"
            } else {
                print "auth        optional      pam_permit.so   # irlume-landing"
            }
            # STASH half of the self-heal: copies PAM_AUTHTOK into PAM data for
            # the session line below. Pure read, no TPM write, no daemon call,
            # so running it after a FAILED password attempt is harmless.
            print "auth        optional      pam_irlume.so reseal"
            adone=1
            next
        }
        # RESEAL half of the self-heal: re-binds the sealed password to current
        # PCRs only after auth SUCCEEDED (session phase runs only then); irlumed
        # also refuses a password its login-hash check rejects. Placed after
        # the session password-auth line.
        /^session[[:space:]]+include[[:space:]]+password-auth/ && !sdone {
            print
            print "session     optional      pam_irlume.so reseal"
            sdone=1
            next
        }
        { print }
    ' "$source_file" > "$body_file"
    if (( with_hash )); then
        body_sha="$(sha256sum "$body_file" | awk '{print $1}')"
        {
            printf '%s; body-sha256=%s\n' "$marker" "$body_sha"
            cat "$body_file"
        } > "$out_file"
    else
        {
            printf '%s\n' "$marker"
            cat "$body_file"
        } > "$out_file"
    fi
}

verify_greeter_anchors() {
    local staged_file="$1" source_label="$2"
    local missing=()
    pam_has_active_module "$staged_file" auth unseal || missing+=("auth unseal")
    pam_has_active_module "$staged_file" auth reseal || missing+=("auth reseal")
    pam_has_active_module "$staged_file" session reseal || missing+=("session reseal")
    if (( ${#missing[@]} )); then
        echo "    ERROR: $source_label has no anchor for: ${missing[*]}" >&2
        echo "    $PAM_GREETER left untouched; nothing was written." >&2
        exit 1
    fi
}

render_lock() {
    local source_file="$1" out_file="$2" with_marker="${3:-1}"
    local body_file=""
    make_staged_file body_file
    awk -v stanza="$LOCK_STANZA" '
        !done && $1=="auth" { print stanza; done=1 }
        { print }
        END { if (!done) exit 1 }
    ' "$source_file" > "$body_file" || return 1
    if (( with_marker )); then
        {
            printf '%s\n' "$LOCK_MARKER"
            cat "$body_file"
        } > "$out_file"
    else
        cp -- "$body_file" "$out_file"
    fi
}

if [[ "$ACTION" == "revert" ]]; then
    verify_trusted_dir_chain "$(dirname "$PAM_GREETER")"
    if [[ -e "$SELINUX_STATE_DIR" || -L "$SELINUX_STATE_DIR" ]]; then
        verify_trusted_dir_chain "$SELINUX_STATE_DIR"
    fi
    verify_safe_pam_file "$GREETER_BACKUP"
    verify_safe_pam_file "$PAM_GREETER"
    verify_safe_pam_file "$LOCK_BACKUP"
    verify_safe_pam_file "$PAM_LOCK"
    refuse_unsafe_path "$SELINUX_OWNED_MARKER"

    # Preflight SELinux revert tooling/state BEFORE mutating any PAM files so a
    # missing or broken semodule never leaves PAM partially reverted.
    revert_selinux_loaded=0
    if [[ -f "$SELINUX_OWNED_MARKER" ]]; then
        if ! command -v semodule >/dev/null 2>&1; then
            echo "ERROR: SELinux ownership marker $SELINUX_OWNED_MARKER exists, but semodule is not installed; cannot remove SELinux module 'irlume'" >&2
            exit 1
        fi
        if ! selinux_modules="$(semodule -l)"; then
            echo "ERROR: failed to query loaded SELinux modules via semodule -l" >&2
            exit 1
        fi
        if grep -qE '^irlume([[:space:]]|$)' <<< "$selinux_modules"; then
            revert_selinux_loaded=1
        fi
    fi

    # Validate both greeter and lock screen state before mutating either file so
    # drift, stale backups, or missing originals abort loudly without data loss.
    greeter_action="none"
    inspect_greeter_markers "$PAM_GREETER"

    expected_greeter=""
    expected_greeter_legacy=""
    expected_lock=""
    expected_lock_legacy=""
    live_body=""
    actual_body_sha=""
    if [[ -f "$GREETER_BACKUP" ]]; then
        if [[ -f "$PAM_GREETER" ]] && (( ! HAS_ANY_MARKER )) && ! pam_has_active_module "$PAM_GREETER" && cmp -s "$GREETER_BACKUP" "$PAM_GREETER"; then
            greeter_action="remove_identical_backup"
        elif [[ ! -f "$PAM_GREETER" ]] || (( ! HAS_MARKER_BACKUP || HAS_MARKER_VENDOR )); then
            echo "ERROR: $GREETER_BACKUP exists, but $PAM_GREETER does not carry the irlume backup marker; refusing to overwrite $PAM_GREETER." >&2
            exit 1
        else
            make_staged_file expected_greeter
            make_staged_file expected_greeter_legacy
            render_greeter "$GREETER_BACKUP" "$MARKER_BACKUP" "$expected_greeter" 0 0
            render_greeter "$GREETER_BACKUP" "$MARKER_BACKUP" "$expected_greeter_legacy" 0 1
            if ! cmp -s "$expected_greeter" "$PAM_GREETER" && ! cmp -s "$expected_greeter_legacy" "$PAM_GREETER"; then
                echo "ERROR: $PAM_GREETER drifted after deploy; refusing to overwrite administrator edits with $GREETER_BACKUP." >&2
                exit 1
            fi
            greeter_action="restore_backup"
        fi
    elif (( HAS_MARKER_BACKUP )); then
        echo "ERROR: $PAM_GREETER carries the backup marker, but $GREETER_BACKUP is missing; refusing to delete $PAM_GREETER." >&2
        exit 1
    elif (( HAS_MARKER_VENDOR )); then
        refuse_unsafe_path "$VENDOR_GREETER"
        if [[ ! -f "$VENDOR_GREETER" ]]; then
            echo "ERROR: $PAM_GREETER carries the vendor override marker, but $VENDOR_GREETER is missing; refusing to delete $PAM_GREETER." >&2
            exit 1
        fi
        if [[ -n "$VENDOR_BODY_SHA" ]]; then
            make_staged_file live_body
            tail -n +2 "$PAM_GREETER" > "$live_body"
            actual_body_sha="$(sha256sum "$live_body" | awk '{print $1}')"
            if [[ "$actual_body_sha" != "$VENDOR_BODY_SHA" ]]; then
                echo "ERROR: $PAM_GREETER drifted from vendor-generated wiring; refusing to delete $PAM_GREETER." >&2
                exit 1
            fi
        else
            make_staged_file expected_greeter
            make_staged_file expected_greeter_legacy
            render_greeter "$VENDOR_GREETER" "$MARKER_VENDOR" "$expected_greeter" 0 0
            render_greeter "$VENDOR_GREETER" "$MARKER_VENDOR" "$expected_greeter_legacy" 0 1
            if ! cmp -s "$expected_greeter" "$PAM_GREETER" && ! cmp -s "$expected_greeter_legacy" "$PAM_GREETER"; then
                echo "ERROR: $PAM_GREETER drifted from vendor-generated wiring; refusing to delete $PAM_GREETER." >&2
                exit 1
            fi
        fi
        greeter_action="remove_vendor_override"
    elif (( HAS_ANY_MARKER )); then
        echo "ERROR: $PAM_GREETER carries an unrecognized irlume marker; refusing to delete $PAM_GREETER." >&2
        exit 1
    fi

    lock_action="none"
    inspect_lock_markers "$PAM_LOCK"
    if [[ -f "$LOCK_BACKUP" ]]; then
        if [[ ! -f "$PAM_LOCK" ]]; then
            echo "ERROR: $LOCK_BACKUP exists while $PAM_LOCK is absent; refusing to overwrite." >&2
            exit 1
        fi
        if (( ! HAS_ANY_LOCK_MARKER )) && ! pam_has_active_module "$PAM_LOCK" && cmp -s "$LOCK_BACKUP" "$PAM_LOCK"; then
            lock_action="remove_identical_backup"
        else
            make_staged_file expected_lock
            make_staged_file expected_lock_legacy
            if ( render_lock "$LOCK_BACKUP" "$expected_lock" 1 && cmp -s "$expected_lock" "$PAM_LOCK" ) \
               || ( (( ! HAS_ANY_LOCK_MARKER )) && render_lock "$LOCK_BACKUP" "$expected_lock_legacy" 0 && cmp -s "$expected_lock_legacy" "$PAM_LOCK" ); then
                lock_action="restore_backup"
            else
                echo "ERROR: $PAM_LOCK drifted after deploy; refusing to overwrite administrator edits with $LOCK_BACKUP." >&2
                exit 1
            fi
        fi
    elif (( HAS_LOCK_MARKER )); then
        echo "ERROR: $PAM_LOCK carries the irlume lock-screen marker, but $LOCK_BACKUP is missing; refusing to edit $PAM_LOCK without its original backup." >&2
        exit 1
    elif (( HAS_ANY_LOCK_MARKER )); then
        echo "ERROR: $PAM_LOCK carries an unrecognized irlume lock-screen marker; refusing to edit $PAM_LOCK." >&2
        exit 1
    fi

    echo "[revert] restoring greeter configuration ($PAM_GREETER)"
    case "$greeter_action" in
        restore_backup)
            mv -fT -- "$GREETER_BACKUP" "$PAM_GREETER"
            if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null && command -v restorecon >/dev/null 2>&1; then
                restorecon -- "$PAM_GREETER" 2>/dev/null || true
            fi
            fsync_path "$(dirname "$PAM_GREETER")"
            echo "[revert] restored $PAM_GREETER from backup ($GREETER_BACKUP)"
            ;;
        remove_identical_backup)
            rm -f -- "$GREETER_BACKUP"
            fsync_path "$(dirname "$GREETER_BACKUP")"
            echo "[revert] removed redundant backup $GREETER_BACKUP (identical to unwired $PAM_GREETER)"
            ;;
        remove_vendor_override)
            rm -f -- "$PAM_GREETER"
            fsync_path "$(dirname "$PAM_GREETER")"
            echo "[revert] removed $PAM_GREETER (vendor $VENDOR_GREETER is authoritative again)"
            ;;
        none)
            echo "[revert] no irlume-managed $PAM_GREETER found; nothing to undo"
            ;;
    esac

    echo "[revert] unwiring lock screen ($PAM_LOCK)"
    case "$lock_action" in
        restore_backup)
            mv -fT -- "$LOCK_BACKUP" "$PAM_LOCK"
            if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null && command -v restorecon >/dev/null 2>&1; then
                restorecon -- "$PAM_LOCK" 2>/dev/null || true
            fi
            fsync_path "$(dirname "$PAM_LOCK")"
            echo "[revert] restored $PAM_LOCK from backup"
            ;;
        remove_identical_backup)
            rm -f -- "$LOCK_BACKUP"
            fsync_path "$(dirname "$LOCK_BACKUP")"
            echo "[revert] removed redundant backup $LOCK_BACKUP (identical to unwired $PAM_LOCK)"
            ;;
        none)
            if [[ -f "$PAM_LOCK" ]] && pam_has_active_module "$PAM_LOCK"; then
                echo "[revert] $PAM_LOCK has active pam_irlume.so wiring not managed by this script; leaving untouched"
            else
                echo "[revert] no irlume-managed wiring in $PAM_LOCK; nothing to undo"
            fi
            ;;
    esac

    echo "[revert] checking SELinux module ownership"
    if [[ ! -f "$SELINUX_OWNED_MARKER" ]]; then
        echo "[revert] SELinux module 'irlume' was not installed by this script; leaving SELinux policy untouched"
    elif (( revert_selinux_loaded )); then
        semodule_err=""
        if ! semodule_err="$(semodule -r irlume 2>&1)"; then
            echo "ERROR: failed to remove SELinux module 'irlume': ${semodule_err:-semodule -r exited non-zero}" >&2
            exit 1
        fi
        rm -f -- "$SELINUX_OWNED_MARKER"
        fsync_path "$SELINUX_STATE_DIR"
        echo "[revert] removed SELinux module 'irlume'"
    else
        rm -f -- "$SELINUX_OWNED_MARKER"
        fsync_path "$SELINUX_STATE_DIR"
        echo "[revert] SELinux module 'irlume' already absent; removed ownership marker"
    fi
    echo "[revert] (daemon/PAM/CLI binaries left in place; 'systemctl disable --now irlumed' to stop)"
    exit 0
fi

echo "=== 0/5 preflight checks ==="
verify_trusted_dir_chain "/usr/local/bin"
verify_trusted_dir_chain "/usr/libexec/irlume"
verify_trusted_dir_chain "$(dirname "$PAM_GREETER")"
verify_trusted_dir_chain "$SELINUX_STATE_DIR"
verify_trusted_lib_dir_chain "/usr/lib64/security" "/usr/lib64/security/pam_irlume.so"

verify_safe_pam_file "$PAM_GREETER"
verify_safe_pam_file "$GREETER_BACKUP"
verify_safe_pam_file "$PAM_LOCK"
verify_safe_pam_file "$LOCK_BACKUP"
snapshot_path_state "$PAM_GREETER" greeter
snapshot_path_state "$GREETER_BACKUP" greeter_backup
snapshot_path_state "$PAM_LOCK" lock
snapshot_path_state "$LOCK_BACKUP" lock_backup
refuse_unsafe_path "$SELINUX_OWNED_MARKER"
refuse_unsafe_path /usr/local/bin/irlumed
refuse_unsafe_path /usr/local/bin/irlume
refuse_unsafe_path /usr/lib64/security/pam_irlume.so
refuse_unsafe_path /usr/libexec/irlume/irlume-kwallet-init
refuse_unsafe_path /usr/libexec/irlume/irlume-gkr-unlock

CARGO_RELEASE_DIR=""
resolve_cargo_release_dir
for binary in irlumed irlume libpam_irlume.so irlume-kwallet-init irlume-gkr-unlock; do
    if [[ -L "$CARGO_RELEASE_DIR/$binary" || ! -f "$CARGO_RELEASE_DIR/$binary" ]]; then
        echo "ERROR: missing or non-regular rebuilt $binary in $CARGO_RELEASE_DIR; build the workspace before deploying" >&2
        exit 1
    fi
done

if ! command -v systemctl >/dev/null 2>&1; then
    echo "ERROR: systemctl not found; cannot deploy irlumed service" >&2
    exit 1
fi
if ! command -v semodule >/dev/null 2>&1; then
    echo "ERROR: semodule not found; this script requires SELinux tools before installing binaries" >&2
    exit 1
fi
if ! selinux_modules="$(semodule -l)"; then
    echo "ERROR: failed to query loaded SELinux modules via semodule -l" >&2
    exit 1
fi
selinux_loaded=0
if grep -qE '^irlume([[:space:]]|$)' <<< "$selinux_modules"; then
    selinux_loaded=1
else
    refuse_unsafe_path "$SELINUX_PP"
    if [[ ! -f "$SELINUX_PP" ]]; then
        if ! command -v make >/dev/null 2>&1; then
            echo "ERROR: make not found and $SELINUX_PP is missing; install make or build $SELINUX_PP first" >&2
            exit 1
        fi
        if [[ ! -f /usr/share/selinux/devel/Makefile ]]; then
            echo "ERROR: missing /usr/share/selinux/devel/Makefile and $SELINUX_PP is absent; install selinux-policy-devel" >&2
            exit 1
        fi
    fi
fi

# Preflight greeter wiring and stage candidate PAM text BEFORE installing any binaries.
greeter_plan="skip"
staged_greeter=""
inspect_greeter_markers "$PAM_GREETER"
if [[ -f "$PAM_GREETER" ]] && pam_has_active_module "$PAM_GREETER" auth unseal; then
    if (( HAS_MARKER_VENDOR )) && [[ -e "$GREETER_BACKUP" ]]; then
        echo "ERROR: conflicting backup $GREETER_BACKUP exists beside vendor-backed $PAM_GREETER; inspect before deploying." >&2
        exit 1
    fi
    if (( HAS_MARKER_BACKUP )) && [[ ! -f "$GREETER_BACKUP" ]]; then
        echo "ERROR: $PAM_GREETER references missing backup $GREETER_BACKUP; inspect before deploying." >&2
        exit 1
    fi
    if (( ! HAS_ANY_MARKER )) && [[ -e "$GREETER_BACKUP" ]]; then
        echo "ERROR: conflicting pre-existing backup $GREETER_BACKUP exists beside unmanaged $PAM_GREETER; inspect before deploying." >&2
        exit 1
    fi
else
    if (( HAS_ANY_MARKER )); then
        echo "ERROR: $PAM_GREETER carries an irlume marker without active pam_irlume.so unseal wiring; inspect or revert before deploying." >&2
        exit 1
    fi
    if [[ -e "$GREETER_BACKUP" ]]; then
        if [[ -f "$PAM_GREETER" && -f "$GREETER_BACKUP" ]] && (( ! HAS_ANY_MARKER )) && cmp -s "$GREETER_BACKUP" "$PAM_GREETER"; then
            greeter_source="$PAM_GREETER"
            greeter_marker="$MARKER_BACKUP"
            greeter_hash=0
            greeter_plan="wire_backup_reuse"
        else
            echo "ERROR: conflicting pre-existing backup $GREETER_BACKUP exists while $PAM_GREETER is not wired by irlume; inspect or restore it first." >&2
            exit 1
        fi
    elif [[ -f "$PAM_GREETER" ]]; then
        greeter_source="$PAM_GREETER"
        greeter_marker="$MARKER_BACKUP"
        greeter_hash=0
        greeter_plan="wire_backup"
    else
        refuse_unsafe_path "$VENDOR_GREETER"
        [[ -f "$VENDOR_GREETER" ]] || {
            echo "ERROR: missing vendor greeter PAM config $VENDOR_GREETER" >&2
            exit 1
        }
        greeter_source="$VENDOR_GREETER"
        greeter_marker="$MARKER_VENDOR"
        greeter_hash=1
        greeter_plan="wire_vendor"
    fi
    make_staged_file staged_greeter
    render_greeter "$greeter_source" "$greeter_marker" "$staged_greeter" "$greeter_hash"
    verify_greeter_anchors "$staged_greeter" "$greeter_source"
fi

# Preflight lock-screen wiring and stage candidate PAM text BEFORE installing any binaries.
lock_plan="skip_absent"
staged_lock=""
inspect_lock_markers "$PAM_LOCK"
if [[ ! -f "$PAM_LOCK" ]]; then
    if [[ -e "$LOCK_BACKUP" ]]; then
        echo "ERROR: conflicting pre-existing backup $LOCK_BACKUP exists while $PAM_LOCK is absent; inspect or restore it first." >&2
        exit 1
    fi
    lock_plan="skip_absent"
elif pam_has_active_module "$PAM_LOCK"; then
    if (( HAS_LOCK_MARKER )) && [[ ! -f "$LOCK_BACKUP" ]]; then
        echo "ERROR: $PAM_LOCK references missing backup $LOCK_BACKUP; inspect before deploying." >&2
        exit 1
    fi
    if (( HAS_ANY_LOCK_MARKER && ! HAS_LOCK_MARKER )); then
        echo "ERROR: $PAM_LOCK carries an unrecognized irlume lock-screen marker; inspect before deploying." >&2
        exit 1
    fi
    if (( ! HAS_ANY_LOCK_MARKER )) && [[ -e "$LOCK_BACKUP" ]]; then
        legacy_check=""
        make_staged_file legacy_check
        if ! [[ -f "$LOCK_BACKUP" ]] || ! render_lock "$LOCK_BACKUP" "$legacy_check" 0 || ! cmp -s "$legacy_check" "$PAM_LOCK"; then
            echo "ERROR: conflicting pre-existing backup $LOCK_BACKUP exists beside unmanaged $PAM_LOCK; inspect before deploying." >&2
            exit 1
        fi
    fi
    lock_plan="skip_wired"
else
    if (( HAS_ANY_LOCK_MARKER )); then
        echo "ERROR: $PAM_LOCK carries an irlume lock-screen marker without active pam_irlume.so wiring; inspect or revert before deploying." >&2
        exit 1
    fi
    if [[ -e "$LOCK_BACKUP" ]]; then
        if [[ -f "$LOCK_BACKUP" ]] && cmp -s "$LOCK_BACKUP" "$PAM_LOCK"; then
            lock_plan="wire_reuse"
        else
            echo "ERROR: conflicting pre-existing backup $LOCK_BACKUP exists while $PAM_LOCK is not wired; inspect or restore it first." >&2
            exit 1
        fi
    else
        lock_plan="wire"
    fi
    make_staged_file staged_lock
    if ! render_lock "$PAM_LOCK" "$staged_lock" 1; then
        echo "ERROR: $PAM_LOCK has no auth directive anchor; nothing was written." >&2
        exit 1
    fi
fi
echo "    preflight passed"

echo "=== 1/5 install rebuilt binaries ==="
ensure_trusted_dir "/usr/local/bin" 0755
ensure_trusted_dir "/usr/libexec/irlume" 0755
atomic_publish_file "$CARGO_RELEASE_DIR/irlumed" /usr/local/bin/irlumed 0755
atomic_publish_file "$CARGO_RELEASE_DIR/irlume" /usr/local/bin/irlume 0755
atomic_publish_file "$CARGO_RELEASE_DIR/libpam_irlume.so" /usr/lib64/security/pam_irlume.so 0644
atomic_publish_file "$CARGO_RELEASE_DIR/irlume-kwallet-init" /usr/libexec/irlume/irlume-kwallet-init 0755
atomic_publish_file "$CARGO_RELEASE_DIR/irlume-gkr-unlock" /usr/libexec/irlume/irlume-gkr-unlock 0755
echo "    installed irlumed, irlume, pam_irlume.so and both keyring helpers"

echo "=== 2/5 load SELinux policy (greeter -> daemon socket) ==="
if (( ! selinux_loaded )); then
    if [[ ! -f "$SELINUX_PP" ]]; then
        echo "    building $SELINUX_PP"
        ( cd "$SELINUX_DIR" && make -f /usr/share/selinux/devel/Makefile irlume.pp >/dev/null )
    fi
    semodule -i "$SELINUX_PP"
    ensure_trusted_dir "$SELINUX_STATE_DIR" 0700
    selinux_marker_tmp=""
    make_staged_file selinux_marker_tmp
    printf 'installed-by=deploy-keyring-unlock.sh\n' > "$selinux_marker_tmp"
    atomic_publish_file "$selinux_marker_tmp" "$SELINUX_OWNED_MARKER" 0600
    echo "    installed SELinux module 'irlume'"
else
    echo "    SELinux module 'irlume' already loaded"
fi

echo "=== 3/5 restart daemon (loads UnsealPassword handler; relabels socket) ==="
systemctl restart irlumed.service
sleep 2
if systemctl is-active irlumed.service >/dev/null; then
    echo "    irlumed active"
else
    echo "daemon failed to start" >&2
    exit 1
fi
echo "    socket label: $(stat -c %C /run/irlume.sock 2>/dev/null || true)"

echo "=== 4/5 wire plasmalogin greeter (face -> KWallet unlock) ==="
case "$greeter_plan" in
    skip)
        echo "    already wired; leaving existing PAM text unchanged"
        echo "    refresh managed recipes separately with: sudo irlume login reconcile"
        ;;
    wire_backup)
        verify_snapshot_unchanged "$PAM_GREETER" greeter
        verify_snapshot_unchanged "$GREETER_BACKUP" greeter_backup
        greeter_orig_mode="$(stat -c %a -- "$PAM_GREETER")"
        atomic_publish_file "$PAM_GREETER" "$GREETER_BACKUP" "$greeter_orig_mode"
        atomic_publish_file "$staged_greeter" "$PAM_GREETER" "$greeter_orig_mode"
        echo "    wrote $PAM_GREETER (backup $GREETER_BACKUP):"
        grep -nE "pam_irlume|password-auth|kwallet|gnome_keyring" "$PAM_GREETER" | sed 's/^/      /'
        ;;
    wire_backup_reuse)
        verify_snapshot_unchanged "$PAM_GREETER" greeter
        verify_snapshot_unchanged "$GREETER_BACKUP" greeter_backup
        greeter_orig_mode="$(stat -c %a -- "$PAM_GREETER")"
        atomic_publish_file "$staged_greeter" "$PAM_GREETER" "$greeter_orig_mode"
        echo "    wrote $PAM_GREETER (reused identical backup $GREETER_BACKUP):"
        grep -nE "pam_irlume|password-auth|kwallet|gnome_keyring" "$PAM_GREETER" | sed 's/^/      /'
        ;;
    wire_vendor)
        verify_snapshot_unchanged "$PAM_GREETER" greeter
        verify_snapshot_unchanged "$GREETER_BACKUP" greeter_backup
        atomic_publish_file "$staged_greeter" "$PAM_GREETER" 0644
        echo "    wrote $PAM_GREETER:"
        grep -nE "pam_irlume|password-auth|kwallet|gnome_keyring" "$PAM_GREETER" | sed 's/^/      /'
        ;;
esac

echo "=== 5/5 wire KDE lock screen (kde-fingerprint, continuous-scan) ==="
case "$lock_plan" in
    skip_absent)
        echo "    $PAM_LOCK not present; skipping (no kscreenlocker fingerprint stack)"
        ;;
    skip_wired)
        echo "    already wired; skipping"
        ;;
    wire)
        verify_snapshot_unchanged "$PAM_LOCK" lock
        verify_snapshot_unchanged "$LOCK_BACKUP" lock_backup
        lock_orig_mode="$(stat -c %a -- "$PAM_LOCK")"
        atomic_publish_file "$PAM_LOCK" "$LOCK_BACKUP" "$lock_orig_mode"
        atomic_publish_file "$staged_lock" "$PAM_LOCK" "$lock_orig_mode"
        echo "    wrote $PAM_LOCK (backup $LOCK_BACKUP):"
        grep -nE "pam_irlume|fingerprint-auth" "$PAM_LOCK" | sed 's/^/      /'
        ;;
    wire_reuse)
        verify_snapshot_unchanged "$PAM_LOCK" lock
        verify_snapshot_unchanged "$LOCK_BACKUP" lock_backup
        lock_orig_mode="$(stat -c %a -- "$PAM_LOCK")"
        atomic_publish_file "$staged_lock" "$PAM_LOCK" "$lock_orig_mode"
        echo "    wrote $PAM_LOCK (reused identical backup $LOCK_BACKUP):"
        grep -nE "pam_irlume|fingerprint-auth" "$PAM_LOCK" | sed 's/^/      /'
        ;;
esac

echo
echo "=== DONE. Next (you, interactively): ==="
echo "  1. Arm your REAL login password:   irlume keyring arm   (skip if already armed)"
echo "  2. Confirm:                         irlume keyring status"
echo "  3. Lock the screen (Super+L), wait, look at the camera; it should unlock."
echo "  4. Log out, then face-login and check the wallet opens with NO password prompt."
echo "  5. Reboot and repeat 4 (the real cold-boot test)."
echo
echo "Revert anytime:  sudo bash $REPO/scripts/deploy-keyring-unlock.sh --revert"

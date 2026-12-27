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
# Run as root:  sudo bash scripts/deploy-keyring-unlock.sh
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

SELINUX_DIR="$REPO/packaging/selinux"
SELINUX_PP="$SELINUX_DIR/irlume.pp"

case "$#:${1:-}" in
    0:)
        ACTION="deploy"
        ;;
    1:--revert)
        ACTION="revert"
        ;;
    *)
        echo "usage: $0 [--revert]" >&2
        exit 2
        ;;
esac

[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }

staged_files=()
cleanup() {
    if (( ${#staged_files[@]} )); then
        rm -f -- "${staged_files[@]}"
    fi
}
trap cleanup EXIT

make_staged_file() {
    local _var="$1" _f
    _f="$(mktemp)"
    staged_files+=("$_f")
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

render_greeter() {
    local source_file="$1" marker="$2" out_file="$3"
    {
        echo "$marker"
        awk -v service="$(basename "$PAM_GREETER")" '
            /^-?auth[[:space:]]/ && !bdone {
                print "auth        optional      pam_irlume.so begin reseal service=" service
                bdone=1
            }
            /^auth[[:space:]]+substack[[:space:]]+password-auth/ && !adone {
                print "auth     [success=1 default=ignore]   pam_irlume.so unseal defer_wallet"
                print                                              # the substack password-auth line
                # Landing target for the success=1 jump. A numeric jump does NOT
                # itself authenticate; without an explicit success here the face
                # path falls off the end of the auth stack (kwallet auth returns
                # IGNORE, postlogin has no auth lines) and PAM defaults to
                # PAM_PERM_DENIED. optional pam_permit supplies that success and
                # is safe: it cannot override a prior password FAILURE (which sets
                # a negative impression first).
                print "auth        optional      pam_permit.so"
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
        ' "$source_file"
    } > "$out_file"
}

verify_greeter_anchors() {
    local staged_file="$1" source_label="$2"
    local missing=()
    grep -q "pam_irlume.so unseal" "$staged_file" || missing+=("auth unseal")
    grep -q "^auth[[:space:]]*optional[[:space:]]*pam_irlume.so reseal" "$staged_file" || missing+=("auth reseal")
    grep -q "^session[[:space:]]*optional[[:space:]]*pam_irlume.so reseal" "$staged_file" || missing+=("session reseal")
    if (( ${#missing[@]} )); then
        echo "    ERROR: $source_label has no anchor for: ${missing[*]}" >&2
        echo "    $PAM_GREETER left untouched; nothing was written." >&2
        exit 1
    fi
}

render_lock() {
    local source_file="$1" out_file="$2"
    awk -v stanza="$LOCK_STANZA" '
        !done && $1=="auth" { print stanza; done=1 }
        { print }
        END { if (!done) exit 1 }
    ' "$source_file" > "$out_file"
}

if [[ "$ACTION" == "revert" ]]; then
    refuse_unsafe_path "$GREETER_BACKUP"
    refuse_unsafe_path "$PAM_GREETER"
    refuse_unsafe_path "$LOCK_BACKUP"
    refuse_unsafe_path "$PAM_LOCK"

    # Validate both greeter and lock screen state before mutating either file so
    # drift, stale backups, or missing originals abort loudly without data loss.
    greeter_action="none"
    has_marker_vendor=0
    has_marker_backup=0
    has_any_marker=0
    if [[ -f "$PAM_GREETER" ]]; then
        grep -Fqx "$MARKER_VENDOR" "$PAM_GREETER" && has_marker_vendor=1
        grep -Fqx "$MARKER_BACKUP" "$PAM_GREETER" && has_marker_backup=1
        grep -Fq "irlume: face-unlock wiring" "$PAM_GREETER" && has_any_marker=1
    fi

    expected_greeter=""
    expected_lock=""
    if [[ -f "$GREETER_BACKUP" ]]; then
        if [[ ! -f "$PAM_GREETER" ]] || (( ! has_marker_backup || has_marker_vendor )); then
            echo "ERROR: $GREETER_BACKUP exists, but $PAM_GREETER does not carry the irlume backup marker; refusing to overwrite $PAM_GREETER." >&2
            exit 1
        fi
        make_staged_file expected_greeter
        render_greeter "$GREETER_BACKUP" "$MARKER_BACKUP" "$expected_greeter"
        if ! cmp -s "$expected_greeter" "$PAM_GREETER"; then
            echo "ERROR: $PAM_GREETER drifted after deploy; refusing to overwrite administrator edits with $GREETER_BACKUP." >&2
            exit 1
        fi
        greeter_action="restore_backup"
    elif (( has_marker_backup )); then
        echo "ERROR: $PAM_GREETER carries the backup marker, but $GREETER_BACKUP is missing; refusing to delete $PAM_GREETER." >&2
        exit 1
    elif (( has_marker_vendor )); then
        refuse_unsafe_path "$VENDOR_GREETER"
        if [[ ! -f "$VENDOR_GREETER" ]]; then
            echo "ERROR: $PAM_GREETER carries the vendor override marker, but $VENDOR_GREETER is missing; refusing to delete $PAM_GREETER." >&2
            exit 1
        fi
        make_staged_file expected_greeter
        render_greeter "$VENDOR_GREETER" "$MARKER_VENDOR" "$expected_greeter"
        if ! cmp -s "$expected_greeter" "$PAM_GREETER"; then
            echo "ERROR: $PAM_GREETER drifted from vendor-generated wiring; refusing to delete $PAM_GREETER." >&2
            exit 1
        fi
        greeter_action="remove_vendor_override"
    elif (( has_any_marker )); then
        echo "ERROR: $PAM_GREETER carries an unrecognized irlume marker; refusing to delete $PAM_GREETER." >&2
        exit 1
    fi

    lock_action="none"
    if [[ -f "$LOCK_BACKUP" ]]; then
        if [[ ! -f "$PAM_LOCK" ]]; then
            echo "ERROR: $LOCK_BACKUP exists while $PAM_LOCK is absent; refusing to overwrite." >&2
            exit 1
        fi
        make_staged_file expected_lock
        if ! render_lock "$LOCK_BACKUP" "$expected_lock" || ! cmp -s "$expected_lock" "$PAM_LOCK"; then
            echo "ERROR: $PAM_LOCK drifted after deploy; refusing to overwrite administrator edits with $LOCK_BACKUP." >&2
            exit 1
        fi
        lock_action="restore_backup"
    elif [[ -f "$PAM_LOCK" ]] && grep -Fq "pam_irlume.so" "$PAM_LOCK"; then
        echo "ERROR: $PAM_LOCK references pam_irlume.so, but $LOCK_BACKUP is missing; refusing to edit $PAM_LOCK without its original backup." >&2
        exit 1
    fi

    echo "[revert] restoring greeter configuration ($PAM_GREETER)"
    case "$greeter_action" in
        restore_backup)
            mv -f "$GREETER_BACKUP" "$PAM_GREETER"
            echo "[revert] restored $PAM_GREETER from backup ($GREETER_BACKUP)"
            ;;
        remove_vendor_override)
            rm -f "$PAM_GREETER"
            echo "[revert] removed $PAM_GREETER (vendor $VENDOR_GREETER is authoritative again)"
            ;;
        none)
            echo "[revert] no irlume-managed $PAM_GREETER found; nothing to undo"
            ;;
    esac

    echo "[revert] unwiring lock screen ($PAM_LOCK)"
    case "$lock_action" in
        restore_backup)
            mv -f "$LOCK_BACKUP" "$PAM_LOCK"
            echo "[revert] restored $PAM_LOCK from backup"
            ;;
        none)
            echo "[revert] no irlume line in $PAM_LOCK; nothing to undo"
            ;;
    esac

    echo "[revert] removing SELinux module"
    if command -v semodule >/dev/null 2>&1; then
        semodule -r irlume 2>/dev/null && echo "[revert] removed SELinux module 'irlume'" || echo "[revert] no SELinux module 'irlume'"
    else
        echo "[revert] semodule not installed; skipping SELinux module removal"
    fi
    echo "[revert] (daemon/PAM/CLI binaries left in place; 'systemctl disable --now irlumed' to stop)"
    exit 0
fi

echo "=== 0/5 preflight checks ==="
refuse_unsafe_path "$PAM_GREETER"
refuse_unsafe_path "$GREETER_BACKUP"
refuse_unsafe_path "$PAM_LOCK"
refuse_unsafe_path "$LOCK_BACKUP"

for binary in irlumed irlume libpam_irlume.so irlume-kwallet-init irlume-gkr-unlock; do
    if [[ -L "$REPO/target/release/$binary" || ! -f "$REPO/target/release/$binary" ]]; then
        echo "ERROR: missing or non-regular rebuilt $binary; build the workspace before deploying" >&2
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
if grep -q '^irlume$' <<< "$selinux_modules"; then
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
if [[ -f "$PAM_GREETER" ]] && grep -q "pam_irlume.so unseal" "$PAM_GREETER"; then
    if grep -Fqx "$MARKER_VENDOR" "$PAM_GREETER" && [[ -e "$GREETER_BACKUP" ]]; then
        echo "ERROR: conflicting backup $GREETER_BACKUP exists beside vendor-backed $PAM_GREETER; inspect before deploying." >&2
        exit 1
    fi
    if grep -Fqx "$MARKER_BACKUP" "$PAM_GREETER" && [[ ! -f "$GREETER_BACKUP" ]]; then
        echo "ERROR: $PAM_GREETER references missing backup $GREETER_BACKUP; inspect before deploying." >&2
        exit 1
    fi
else
    if [[ -e "$GREETER_BACKUP" ]]; then
        echo "ERROR: conflicting pre-existing backup $GREETER_BACKUP exists while $PAM_GREETER is not wired by irlume; inspect or restore it first." >&2
        exit 1
    fi
    if [[ -f "$PAM_GREETER" ]]; then
        greeter_source="$PAM_GREETER"
        greeter_marker="$MARKER_BACKUP"
        greeter_plan="wire_backup"
    else
        refuse_unsafe_path "$VENDOR_GREETER"
        [[ -f "$VENDOR_GREETER" ]] || {
            echo "ERROR: missing vendor greeter PAM config $VENDOR_GREETER" >&2
            exit 1
        }
        greeter_source="$VENDOR_GREETER"
        greeter_marker="$MARKER_VENDOR"
        greeter_plan="wire_vendor"
    fi
    make_staged_file staged_greeter
    render_greeter "$greeter_source" "$greeter_marker" "$staged_greeter"
    verify_greeter_anchors "$staged_greeter" "$greeter_source"
fi

# Preflight lock-screen wiring and stage candidate PAM text BEFORE installing any binaries.
lock_plan="skip_absent"
staged_lock=""
if [[ ! -f "$PAM_LOCK" ]]; then
    if [[ -e "$LOCK_BACKUP" ]]; then
        echo "ERROR: conflicting pre-existing backup $LOCK_BACKUP exists while $PAM_LOCK is absent; inspect or restore it first." >&2
        exit 1
    fi
    lock_plan="skip_absent"
elif grep -q "pam_irlume.so" "$PAM_LOCK"; then
    lock_plan="skip_wired"
else
    if [[ -e "$LOCK_BACKUP" ]]; then
        echo "ERROR: conflicting pre-existing backup $LOCK_BACKUP exists while $PAM_LOCK is not wired; inspect or restore it first." >&2
        exit 1
    fi
    make_staged_file staged_lock
    if ! render_lock "$PAM_LOCK" "$staged_lock"; then
        echo "ERROR: $PAM_LOCK has no auth directive anchor; nothing was written." >&2
        exit 1
    fi
    lock_plan="wire"
fi
echo "    preflight passed"

echo "=== 1/5 install rebuilt binaries ==="
install -m755 "$REPO/target/release/irlumed"  /usr/local/bin/irlumed
install -m755 "$REPO/target/release/irlume"   /usr/local/bin/irlume
install -m644 "$REPO/target/release/libpam_irlume.so" /usr/lib64/security/pam_irlume.so
install -Dm755 "$REPO/target/release/irlume-kwallet-init" /usr/libexec/irlume/irlume-kwallet-init
install -Dm755 "$REPO/target/release/irlume-gkr-unlock" /usr/libexec/irlume/irlume-gkr-unlock
echo "    installed irlumed, irlume, pam_irlume.so and both keyring helpers"

echo "=== 2/5 load SELinux policy (greeter → daemon socket) ==="
if (( ! selinux_loaded )); then
    if [[ ! -f "$SELINUX_PP" ]]; then
        echo "    building $SELINUX_PP"
        ( cd "$SELINUX_DIR" && make -f /usr/share/selinux/devel/Makefile irlume.pp >/dev/null )
    fi
    semodule -i "$SELINUX_PP"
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

echo "=== 4/5 wire plasmalogin greeter (face → KWallet unlock) ==="
case "$greeter_plan" in
    skip)
        echo "    already wired; leaving existing PAM text unchanged"
        echo "    refresh managed recipes separately with: sudo irlume login reconcile"
        ;;
    wire_backup)
        cp -a "$PAM_GREETER" "$GREETER_BACKUP"
        install -m 644 "$staged_greeter" "$PAM_GREETER"
        echo "    wrote $PAM_GREETER (backup $GREETER_BACKUP):"
        grep -nE "pam_irlume|password-auth|kwallet|gnome_keyring" "$PAM_GREETER" | sed 's/^/      /'
        ;;
    wire_vendor)
        install -m 644 "$staged_greeter" "$PAM_GREETER"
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
        cp -a "$PAM_LOCK" "$LOCK_BACKUP"
        install -m 644 "$staged_lock" "$PAM_LOCK"
        echo "    wrote $PAM_LOCK (backup $LOCK_BACKUP):"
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

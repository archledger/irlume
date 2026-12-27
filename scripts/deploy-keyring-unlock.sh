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

[[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }

staged=""
cleanup() {
    if [[ -n "${staged:-}" ]]; then
        rm -f "$staged"
    fi
}
trap cleanup EXIT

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

if [[ "${1:-}" == "--revert" ]]; then
    echo "[revert] restoring greeter configuration ($PAM_GREETER)"
    refuse_unsafe_path "$GREETER_BACKUP"
    refuse_unsafe_path "$PAM_GREETER"
    if [[ -f "$GREETER_BACKUP" ]]; then
        mv -f "$GREETER_BACKUP" "$PAM_GREETER"
        echo "[revert] restored $PAM_GREETER from backup ($GREETER_BACKUP)"
    elif [[ -f "$PAM_GREETER" ]] && grep -q "irlume: face-unlock wiring" "$PAM_GREETER"; then
        rm -f "$PAM_GREETER"
        echo "[revert] removed $PAM_GREETER (vendor $VENDOR_GREETER is authoritative again)"
    else
        echo "[revert] no irlume-managed $PAM_GREETER found; nothing to undo"
    fi
    echo "[revert] unwiring lock screen ($PAM_LOCK)"
    refuse_unsafe_path "$LOCK_BACKUP"
    refuse_unsafe_path "$PAM_LOCK"
    if [[ -f "$LOCK_BACKUP" ]]; then
        mv -f "$LOCK_BACKUP" "$PAM_LOCK"
        echo "[revert] restored $PAM_LOCK from backup"
    elif [[ -f "$PAM_LOCK" ]] && grep -q "pam_irlume.so" "$PAM_LOCK"; then
        staged=$(mktemp)
        awk '!/pam_irlume\.so/' "$PAM_LOCK" > "$staged"
        install -m 644 "$staged" "$PAM_LOCK"
        rm -f "$staged"
        staged=""
        echo "[revert] stripped pam_irlume line from $PAM_LOCK"
    else
        echo "[revert] no irlume line in $PAM_LOCK; nothing to undo"
    fi
    echo "[revert] removing SELinux module"
    semodule -r irlume 2>/dev/null && echo "[revert] removed SELinux module 'irlume'" || echo "[revert] no SELinux module 'irlume'"
    echo "[revert] (daemon/PAM/CLI binaries left in place; 'systemctl disable --now irlumed' to stop)"
    exit 0
fi

echo "=== 1/5 install rebuilt binaries ==="
for binary in irlumed irlume libpam_irlume.so irlume-kwallet-init irlume-gkr-unlock; do
    [[ -f "$REPO/target/release/$binary" ]] || {
        echo "missing rebuilt $binary; build the workspace before deploying"
        exit 1
    }
done
install -m755 "$REPO/target/release/irlumed"  /usr/local/bin/irlumed
install -m755 "$REPO/target/release/irlume"   /usr/local/bin/irlume
install -m644 "$REPO/target/release/libpam_irlume.so" /usr/lib64/security/pam_irlume.so
install -Dm755 "$REPO/target/release/irlume-kwallet-init" /usr/libexec/irlume/irlume-kwallet-init
install -Dm755 "$REPO/target/release/irlume-gkr-unlock" /usr/libexec/irlume/irlume-gkr-unlock
echo "    installed irlumed, irlume, pam_irlume.so and both keyring helpers"

echo "=== 2/5 load SELinux policy (greeter → daemon socket) ==="
if ! semodule -l | grep -q '^irlume$'; then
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
systemctl is-active irlumed.service >/dev/null && echo "    irlumed active" || { echo "daemon failed to start"; exit 1; }
echo "    socket label: $(ls -Z /run/irlume.sock 2>/dev/null | awk '{print $1}')"

echo "=== 4/5 wire plasmalogin greeter (face → KWallet unlock) ==="
refuse_unsafe_path "$PAM_GREETER"
refuse_unsafe_path "$GREETER_BACKUP"
if [[ -f "$PAM_GREETER" ]] && grep -q "pam_irlume.so unseal" "$PAM_GREETER"; then
    echo "    already wired; leaving existing PAM text unchanged"
    echo "    refresh managed recipes separately with: sudo irlume login reconcile"
else
    greeter_had_existing=0
    if [[ -f "$PAM_GREETER" ]]; then
        greeter_had_existing=1
        greeter_source="$PAM_GREETER"
        greeter_marker="$MARKER_BACKUP"
    else
        if [[ -e "$GREETER_BACKUP" ]]; then
            echo "    ERROR: $GREETER_BACKUP exists while $PAM_GREETER is absent; inspect or restore it first." >&2
            exit 1
        fi
        refuse_unsafe_path "$VENDOR_GREETER"
        [[ -f "$VENDOR_GREETER" ]] || {
            echo "    ERROR: missing vendor greeter PAM config $VENDOR_GREETER" >&2
            exit 1
        }
        greeter_source="$VENDOR_GREETER"
        greeter_marker="$MARKER_VENDOR"
    fi
    staged=$(mktemp)
    {
        echo "$greeter_marker"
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
        ' "$greeter_source"
    } > "$staged"

    # Both transforms above are anchored to a specific PAM line. If neither
    # anchor is present, awk copies the file through unchanged and every
    # variable stays unset, so the result is a PAM file carrying the marker and
    # NO face line, written over the live stack and reported as success. Staging
    # first means a stack that could not be wired is never written at all,
    # rather than written wrong and then detected.
    missing=()
    grep -q "pam_irlume.so unseal" "$staged" || missing+=("auth unseal")
    grep -q "^auth[[:space:]]*optional[[:space:]]*pam_irlume.so reseal" "$staged" || missing+=("auth reseal")
    grep -q "^session[[:space:]]*optional[[:space:]]*pam_irlume.so reseal" "$staged" || missing+=("session reseal")
    if (( ${#missing[@]} )); then
        echo "    ERROR: $greeter_source has no anchor for: ${missing[*]}" >&2
        echo "    $PAM_GREETER left untouched; nothing was written." >&2
        exit 1
    fi
    if (( greeter_had_existing )); then
        if [[ ! -f "$GREETER_BACKUP" ]]; then
            cp -a "$PAM_GREETER" "$GREETER_BACKUP"
        fi
        install -m 644 "$staged" "$PAM_GREETER"
        rm -f "$staged"
        staged=""
        echo "    wrote $PAM_GREETER (backup $GREETER_BACKUP):"
    else
        install -m 644 "$staged" "$PAM_GREETER"
        rm -f "$staged"
        staged=""
        echo "    wrote $PAM_GREETER:"
    fi
    grep -nE "pam_irlume|password-auth|kwallet|gnome_keyring" "$PAM_GREETER" | sed 's/^/      /'
fi

echo "=== 5/5 wire KDE lock screen (kde-fingerprint, continuous-scan) ==="
refuse_unsafe_path "$PAM_LOCK"
refuse_unsafe_path "$LOCK_BACKUP"
if [[ ! -f "$PAM_LOCK" ]]; then
    echo "    $PAM_LOCK not present; skipping (no kscreenlocker fingerprint stack)"
elif grep -q "pam_irlume.so" "$PAM_LOCK"; then
    echo "    already wired; skipping"
else
    [[ -f "$LOCK_BACKUP" ]] || cp -a "$PAM_LOCK" "$LOCK_BACKUP"
    # Insert our line before the first auth directive (linhello pattern).
    staged=$(mktemp)
    awk -v stanza="$LOCK_STANZA" '
        !done && $1=="auth" { print stanza; done=1 }
        { print }
    ' "$LOCK_BACKUP" > "$staged"
    install -m 644 "$staged" "$PAM_LOCK"
    rm -f "$staged"
    staged=""
    echo "    wrote $PAM_LOCK (backup $LOCK_BACKUP):"
    grep -nE "pam_irlume|fingerprint-auth" "$PAM_LOCK" | sed 's/^/      /'
fi

echo
echo "=== DONE. Next (you, interactively): ==="
echo "  1. Arm your REAL login password:   irlume keyring arm   (skip if already armed)"
echo "  2. Confirm:                         irlume keyring status"
echo "  3. Lock the screen (Super+L), wait, look at the camera; it should unlock."
echo "  4. Log out, then face-login and check the wallet opens with NO password prompt."
echo "  5. Reboot and repeat 4 (the real cold-boot test)."
echo
echo "Revert anytime:  sudo bash $REPO/scripts/deploy-keyring-unlock.sh --revert"

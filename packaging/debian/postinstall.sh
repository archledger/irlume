#!/bin/sh
set -e
# Dispatch on the maintainer-script action first so abort-remove (which dpkg
# invokes with an empty $2) is never mistaken for a fresh configure, and skip
# live host/systemd/AppArmor operations when DPKG_ROOT targets an offline root.
case "${1:-}" in
    configure)
        if [ -z "${DPKG_ROOT:-}" ]; then
            # Load the AppArmor profile FIRST so the daemon is confined at start
            # (AppArmor binds confinement at exec time; the profile enforces,
            # soak-validated). Then try-restart picks up confinement on an
            # upgrade where the daemon is already running (enable --now is a
            # no-op for a running unit).
            if command -v apparmor_parser >/dev/null 2>&1; then
                # SAY SO on failure. This used to discard both the output and the
                # status, so when the profile declared an ABI the installed parser
                # did not have, every Debian 12 and Ubuntu 22.04 install came up
                # UNCONFINED and the package still exited 0. The load is still not
                # fatal (a machine with AppArmor disabled in the kernel is a normal
                # configuration, and refusing to install there would be worse),
                # but a confinement that did not take is not something to hide.
                if ! apparmor_parser -r /etc/apparmor.d/usr.bin.irlumed 2>&1; then
                    echo "irlume: WARNING: the AppArmor profile did not load; irlumed will" >&2
                    echo "irlume: run unconfined. Report the parser error above at" >&2
                    echo "irlume: https://github.com/archledger/irlume/issues/new/choose" >&2
                fi
            fi
            if [ -d /run/systemd/system ]; then
                systemctl daemon-reload 2>/dev/null || true
            fi
            # Create the setgid lock directory (#542) BEFORE any daemon start
            # below: the first lock the daemon creates sets the group it will
            # keep, and a fresh install has had no boot to apply the tmpfiles.d
            # rule yet.
            systemd-tmpfiles --create irlume.conf || true
        fi
        # Record whether irlumed.service was already running before a first
        # configure enables and starts it: an adopted pre-existing daemon still
        # needs try-restart to pick up the new binary and AppArmor profile,
        # whereas a freshly started daemon should finish its first model load
        # uninterrupted.
        daemon_was_active=0
        if [ -z "${2:-}" ] && [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ] &&
            command -v systemctl >/dev/null 2>&1 &&
            systemctl is-active --quiet irlumed.service 2>/dev/null; then
            daemon_was_active=1
        fi
        # Enable units ONLY on first configure ($2 empty). On a live systemd
        # root, enable --now also starts them; on an offline/chroot/DPKG_ROOT
        # root, enable persistently without starting or touching live services.
        # On an upgrade, re-enabling would override a unit the user deliberately
        # disabled; try-restart below picks up the new binary/unit for a running
        # daemon and is a no-op for a stopped one.
        if [ -z "${2:-}" ] && command -v systemctl >/dev/null 2>&1; then
            if [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ]; then
                # The socket first: see packaging/systemd/irlumed.socket (#244).
                systemctl enable --now irlumed.socket irlumed.service 2>/dev/null || true
                # Watches greeter PAM files and re-applies irlume wiring after a
                # distro update strips it. Self-gates on the login.wired marker, so
                # it stays idle until `irlume login enable` runs.
                systemctl enable --now irlume-reconcile.path 2>/dev/null || true
                # Backstop: the path unit does not see a file replaced by rename.
                systemctl enable --now irlume-reconcile.timer 2>/dev/null || true
                # The .service runs at boot + on PAM change; --now runs one
                # reconcile so an upgrade adopts an already-wired install into the
                # self-heal marker and a same-transaction strip is re-applied.
                # Self-gates; no-op on a fresh box.
                systemctl enable --now irlume-reconcile.service 2>/dev/null || true
            elif [ -z "${DPKG_ROOT:-}" ]; then
                systemctl enable irlumed.socket irlumed.service 2>/dev/null || true
                systemctl enable irlume-reconcile.path 2>/dev/null || true
                systemctl enable irlume-reconcile.timer 2>/dev/null || true
                systemctl enable irlume-reconcile.service 2>/dev/null || true
            else
                systemctl --root="$DPKG_ROOT" enable irlumed.socket irlumed.service 2>/dev/null || true
                systemctl --root="$DPKG_ROOT" enable irlume-reconcile.path 2>/dev/null || true
                systemctl --root="$DPKG_ROOT" enable irlume-reconcile.timer 2>/dev/null || true
                systemctl --root="$DPKG_ROOT" enable irlume-reconcile.service 2>/dev/null || true
            fi
        fi
        # The timer is NEW in 0.7.0. Arm it once on first install or an upgrade
        # from before that release, recorded by a marker so a later disable is
        # respected. A newer install from another package lane can lack this
        # marker despite already having the timer; its absence alone must not
        # undo an admin choice. Only record the marker when systemctl actually
        # enabled the timer (never when systemctl is absent or fails).
        state_dir="${DPKG_ROOT:-}/var/lib/irlume"
        if [ ! -e "${state_dir}/.reconcile-timer-armed" ] &&
            { [ -z "${2:-}" ] || dpkg --compare-versions "$2" lt 0.7.0; } &&
            command -v systemctl >/dev/null 2>&1; then
            timer_enabled=0
            if [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ]; then
                if systemctl enable --now irlume-reconcile.timer 2>/dev/null; then
                    timer_enabled=1
                fi
            elif [ -z "${DPKG_ROOT:-}" ]; then
                if systemctl enable irlume-reconcile.timer 2>/dev/null; then
                    timer_enabled=1
                fi
            else
                if systemctl --root="$DPKG_ROOT" enable irlume-reconcile.timer 2>/dev/null; then
                    timer_enabled=1
                fi
            fi
            if [ "$timer_enabled" -eq 1 ]; then
                if [ -z "${DPKG_ROOT:-}" ]; then
                    # /var/lib is system-owned and already exists; only the leaf is ours.
                    # shellcheck disable=SC2174
                    mkdir -p -m 0700 /var/lib/irlume
                    : > /var/lib/irlume/.reconcile-timer-armed
                else
                    # shellcheck disable=SC2174
                    mkdir -p -m 0700 "${DPKG_ROOT}/var/lib/irlume"
                    : > "${DPKG_ROOT}/var/lib/irlume/.reconcile-timer-armed"
                fi
            fi
        fi
        # Run one reconcile on UPGRADE too. The block above is fresh-install
        # only, and its comment claimed the run made "an upgrade adopt an
        # already-wired install" while sitting inside the branch an upgrade
        # never takes: traced against the built package, `configure 0.8.1`
        # called daemon-reload, is-enabled, enable-socket and try-restart, and
        # no reconcile. Fedora's %post and Arch's post_upgrade both run it. It
        # self-gates on the login.wired marker, so it is a no-op on a box that
        # never wired login, and it runs only while the service is enabled:
        # `systemctl start` also runs a disabled unit, which would undo an
        # administrator's disable.
        if [ -n "${2:-}" ] && [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ] &&
            systemctl is-enabled --quiet irlume-reconcile.service 2>/dev/null; then
            systemctl start irlume-reconcile.service 2>/dev/null || true
        fi
        # The socket first shipped in 0.8.1. Migrate older releases only:
        # repeating this on modern upgrades would undo an administrator's
        # socket disable/stop.
        if [ -n "${2:-}" ] && [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ] &&
            dpkg --compare-versions "$2" lt 0.8.1 &&
            systemctl is-enabled --quiet irlumed.service 2>/dev/null; then
            # An enabled service can still be deliberately stopped. Preserve
            # that runtime choice while enabling its new socket for the next
            # boot.
            if systemctl is-active --quiet irlumed.service 2>/dev/null; then
                systemctl enable --now irlumed.socket 2>/dev/null || true
            else
                systemctl enable irlumed.socket 2>/dev/null || true
            fi
        fi
        if [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ] &&
            { [ -n "${2:-}" ] || [ "$daemon_was_active" -eq 1 ]; }; then
            systemctl try-restart irlumed.service 2>/dev/null || true
        fi
        cat <<'EOF'
irlume installed. Next steps:
  irlume tui                         # enroll your face + configure
  sudo irlume login enable --apply   # opt-in: wire greeter/lock screen
(most Hello cameras need no emitter step; if IR frames stay dark,
 sudo irlume ir-setup writes to the camera and tells you so first)
Password login remains available when face authentication is retry-limited.
EOF
        # Where to report a problem, on first install only ($2 empty): the six
        # lines of WHERE_TO_REPORT in crates/irlume-cli/src/where_to_report.rs,
        # whose test compares every copy with it.
        if [ -z "${2:-}" ]; then
            cat <<'EOF'

Security problem (a photo, video, mask or another person got in,
face sign-in worked without your face, or face data was exposed),
or not sure? Never post it publicly. Report it privately:
https://github.com/archledger/irlume/security/advisories/new
or the e-mail address in SECURITY.md.
Anything else: https://github.com/archledger/irlume/issues/new/choose
Your own words are fine; attach the file `irlume support-report` writes.
EOF
        fi
        ;;
    abort-upgrade|abort-deconfigure|abort-remove)
        # Never re-enable or start units on abort recovery: an aborted removal
        # with empty $2 must preserve administrator disable/stop choices.
        if [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ]; then
            systemctl daemon-reload 2>/dev/null || true
            if [ -n "${2:-}" ]; then
                systemctl try-restart irlumed.service 2>/dev/null || true
            fi
        fi
        ;;
esac

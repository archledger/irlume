#!/bin/sh
set -e
# The removed LightDM drop-in must leave the manager's dependency graph too.
# Reload only after removal, when the unit files and executable are gone;
# an upgrade still needs the old graph until postinstall loads its replacement.
case "${1:-}" in
    remove|purge)
        # Drop derived host-local prepacked ONNX weights (ADR-0047) on package
        # removal or purge so ~950 MiB is not orphaned; upgrades preserve them.
        if [ -d "${DPKG_ROOT:-}/var/cache/irlume" ]; then
            rm -rf "${DPKG_ROOT:-}/var/cache/irlume"
        fi
        if [ -z "${DPKG_ROOT:-}" ] && [ -d /run/systemd/system ]; then
            systemctl daemon-reload 2>/dev/null || true
        fi
        ;;
esac

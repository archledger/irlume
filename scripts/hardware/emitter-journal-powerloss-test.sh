#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Does the undo record survive a real power loss?
#
#   sudo bash scripts/hardware/emitter-journal-powerloss-test.sh <worktree> [ir-node] [rgb-node]
#
# `echo b > /proc/sysrq-trigger` reboots the kernel IMMEDIATELY: no sync, no
# unmount, no userspace shutdown. Anything sitting in the page cache is gone.
# That is as close to pulling the plug as a machine can get to itself.
#
# THE CANARY. A test that only checks the record is still there afterwards can
# pass for the wrong reason: ext4 commits its journal every few seconds anyway,
# so the record might survive because the filesystem happened to flush, not
# because irlume fsynced it. So a second file is written immediately after,
# through a plain redirect with no fsync at all, and both are checked after the
# reboot. The record surviving while the canary does NOT is what makes this
# evidence about irlume rather than about ext4's timers.
#
# Run detached: this script kills the machine it is running on.
set -uo pipefail

TREE="${1:?usage: $0 <worktree> [ir-node] [rgb-node]}"
IR="${2:-/dev/video2}"
RGB="${3:-/dev/video0}"
STATE=/var/lib/irlume-powertest
OUT=/var/lib/irlume-powertest-out
SOCK="/run/irlume-power-$$.sock"
MODELS=/usr/share/irlume/models
PARK=1,3,1,0,0,0,0,0,0

[ "$(id -u)" -eq 0 ] || {
    echo "needs root" >&2
    exit 2
}

is_allowed_owner() {
    local uid="$1"
    if [[ "$uid" -eq 0 ]]; then
        return 0
    fi
    if [[ "${SUDO_UID:-}" =~ ^[0-9]+$ && "$uid" -eq "$SUDO_UID" ]]; then
        return 0
    fi
    return 1
}

verify_trusted_dir_ancestors() {
    local dir="$1" label="${2:-$1}" cur="" part="" uid="" mode_oct="" mode_val=0
    local -a parts=()
    if [[ "$dir" != /* ]]; then
        echo "refusing: $label must be an absolute path: $dir" >&2
        return 1
    fi
    cur="/"
    if [[ -L "$cur" || ! -d "$cur" ]]; then
        echo "refusing: $label ancestor $cur is not a real directory" >&2
        return 1
    fi
    uid="$(stat -c %u -- "$cur")" || return 1
    mode_oct="$(stat -c %a -- "$cur")" || return 1
    mode_val=$((8#$mode_oct))
    if (( uid != 0 || (mode_val & 0022) != 0 )); then
        echo "refusing: $label ancestor $cur has untrusted owner $uid or mode $mode_oct" >&2
        return 1
    fi
    cur=""
    IFS='/' read -r -a parts <<< "${dir#/}"
    for part in "${parts[@]}"; do
        [[ -n "$part" ]] || continue
        cur="${cur}/${part}"
        if [[ -L "$cur" || ! -d "$cur" ]]; then
            echo "refusing: $label ancestor $cur is a symlink or not a directory" >&2
            return 1
        fi
        uid="$(stat -c %u -- "$cur")" || {
            echo "refusing: failed to stat owner of $cur" >&2
            return 1
        }
        mode_oct="$(stat -c %a -- "$cur")" || {
            echo "refusing: failed to stat mode of $cur" >&2
            return 1
        }
        mode_val=$((8#$mode_oct))
        if (( (mode_val & 0002) != 0 )); then
            echo "refusing: $label resides under world-writable directory $cur (mode $mode_oct)" >&2
            return 1
        fi
        if [[ "$cur" == "/tmp" || "$cur" == "/var/tmp" || "$cur" == "/dev/shm" ]]; then
            echo "refusing: $label resides under shared temporary directory $cur" >&2
            return 1
        fi
        if (( (mode_val & 0020) != 0 )); then
            echo "refusing: $label resides under group-writable directory $cur (mode $mode_oct); tighten permissions first (e.g. chmod -R go-w \"$TREE\")" >&2
            return 1
        fi
        if ! is_allowed_owner "$uid"; then
            echo "refusing: $label ancestor $cur owned by untrusted uid $uid" >&2
            return 1
        fi
    done
}

verify_trusted_binary() {
    local bin="$1" label="${2:-$1}" parent="" uid="" mode_oct="" mode_val=0
    parent="$(dirname "$bin")"
    verify_trusted_dir_ancestors "$parent" "$label" || return 1
    if [[ -L "$bin" || ! -f "$bin" || ! -x "$bin" ]]; then
        echo "refusing: $label ($bin) is missing, a symlink, or not a regular executable" >&2
        return 1
    fi
    uid="$(stat -c %u -- "$bin")" || {
        echo "refusing: failed to stat owner of $bin" >&2
        return 1
    }
    mode_oct="$(stat -c %a -- "$bin")" || {
        echo "refusing: failed to stat mode of $bin" >&2
        return 1
    }
    mode_val=$((8#$mode_oct))
    if ! is_allowed_owner "$uid"; then
        echo "refusing: $label ($bin) owned by untrusted uid $uid" >&2
        return 1
    fi
    if (( (mode_val & 0022) != 0 )); then
        echo "refusing: $label ($bin) is group-writable or world-writable (mode $mode_oct); tighten permissions first (e.g. chmod go-w \"$bin\")" >&2
        return 1
    fi
}

prepare_private_dir() {
    local dir="$1" label="${2:-private directory}" mode owner expected_uid
    expected_uid="$(id -u)" || {
        echo "refusing: failed to determine effective uid for $label $dir" >&2
        return 1
    }
    if [[ -L "$dir" || ( -e "$dir" && ! -d "$dir" ) ]]; then
        echo "refusing: $label $dir is not a real directory" >&2
        return 1
    fi
    if [[ ! -d "$dir" ]]; then
        mkdir -m 0700 "$dir" || {
            echo "refusing: failed to create $label $dir" >&2
            return 1
        }
    fi
    chmod 0700 "$dir" || {
        echo "refusing: failed to tighten permissions on $label $dir" >&2
        return 1
    }
    if [[ -L "$dir" || ! -d "$dir" ]]; then
        echo "refusing: $label $dir is not a real directory after setup" >&2
        return 1
    fi
    mode="$(stat -c %a "$dir")" || {
        echo "refusing: failed to stat $label $dir" >&2
        return 1
    }
    owner="$(stat -c %u "$dir")" || {
        echo "refusing: failed to stat owner of $label $dir" >&2
        return 1
    }
    if [[ "$mode" != "700" || "$owner" != "$expected_uid" ]]; then
        echo "refusing: $label $dir has mode $mode owner $owner (expected 700 uid $expected_uid)" >&2
        return 1
    fi
}

reset_private_persistent_dir() {
    local dir="$1" label="$2" owner=""
    verify_trusted_dir_ancestors "$(dirname "$dir")" "$label parent" || return 1
    if [[ -L "$dir" || ( -e "$dir" && ! -d "$dir" ) ]]; then
        echo "refusing: $label $dir is a symlink or non-directory" >&2
        return 1
    fi
    if [[ -d "$dir" ]]; then
        owner="$(stat -c %u -- "$dir")" || return 1
        if (( owner != 0 )); then
            echo "refusing: pre-existing $label $dir is owned by uid $owner (expected 0)" >&2
            return 1
        fi
        rm -rf -- "$dir" || return 1
    fi
    prepare_private_dir "$dir" "$label"
}

if [[ -L "$TREE" || ! -d "$TREE" ]]; then
    echo "refusing: worktree $TREE is missing, a symlink, or not a directory" >&2
    exit 2
fi
TREE_REAL="$(realpath -e -- "$TREE")" || {
    echo "refusing: failed to resolve worktree path $TREE" >&2
    exit 2
}
if [[ "$TREE" == /* ]]; then
    verify_trusted_dir_ancestors "$TREE" "worktree" || exit 2
fi
verify_trusted_dir_ancestors "$TREE_REAL" "worktree" || exit 2
TREE="$TREE_REAL"

DAEMON="$TREE/target/release/irlumed"
CLI="$TREE/target/release/irlume"
verify_trusted_binary "$DAEMON" "irlumed" || exit 2
verify_trusted_binary "$CLI" "irlume" || exit 2

reset_private_persistent_dir "$STATE" "private state directory" || exit 2
prepare_private_dir "$STATE/locks" "emitter lock directory" || exit 2
reset_private_persistent_dir "$OUT" "output directory" || exit 2
# Make the setup durable BEFORE the dangerous part, so what survives afterwards
# is only ever about the window under test.
sync

daemon_pid=""
setup_pid=""
start_daemon() { # $1 = tag, $2 = override
    prepare_private_dir "$STATE/locks" "emitter lock directory" || return 1
    rm -f "$SOCK"
    env IRLUME_SOCKET="$SOCK" IRLUME_STATE_DIR="$STATE" \
        IRLUME_IR_EMITTER_CONF="$STATE/ir_emitter.conf" \
        IRLUME_EMITTER_LOCK_DIR="$STATE/locks" \
        IRLUME_RGB_DEVICE="$RGB" IRLUME_IR_DEVICE="$IR" \
        IRLUME_IR_EMITTER="$2" IRLUME_LOG_EMITTER_WRITES=1 \
        IRLUME_DET_MODEL="$MODELS/face_detection_yunet_2023mar.onnx" \
        IRLUME_MODEL="$MODELS/glintr100.onnx" \
        IRLUME_MESH_MODEL="$MODELS/face_landmark.onnx" \
        IRLUME_BLAZE_MODEL="$MODELS/blaze_face_short_range.onnx" \
        "$DAEMON" >"$OUT/daemon-$1.log" 2>&1 &
    daemon_pid=$!
    for _ in $(seq 1 400); do
        [ -S "$SOCK" ] && return 0
        kill -0 "$daemon_pid" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

stop_daemon() {
    if [[ -n "$daemon_pid" ]]; then
        kill -TERM "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
        daemon_pid=""
    fi
    rm -f "$SOCK"
}

systemctl stop irlumed
sleep 1

# Park, so discovery has a real difference to measure and therefore writes.
start_daemon park "4:6:$PARK" || {
    stop_daemon
    echo "park daemon failed" >"$OUT/ABORTED"
    sync
    systemctl start irlumed
    exit 2
}
stop_daemon

start_daemon victim off || {
    stop_daemon
    echo "victim daemon failed" >"$OUT/ABORTED"
    sync
    systemctl start irlumed
    exit 2
}

# Everything written so far is deliberately made durable, so the only thing the
# reboot can prove or disprove is the record.
sync

IRLUME_SOCKET="$SOCK" "$CLI" ir-setup \
    >"$OUT/setup.out" 2>&1 &
setup_pid=$!

for _ in $(seq 1 1200); do
    if grep -aq "journal saved" "$OUT/daemon-victim.log" 2>/dev/null; then
        # The canary: same directory, same filesystem, written NOW, never
        # fsynced. If this survives too, the reboot proved nothing.
        echo "if you can read me, the page cache was flushed by something else" \
            >"$STATE/canary-not-fsynced"
        sysctl -w kernel.sysrq=128 >/dev/null
        echo b >/proc/sysrq-trigger
        # Not reached.
        exit 0
    fi
    kill -0 "$setup_pid" 2>/dev/null || break
    sleep 0.05
done

# Only here if no record was ever written: report and put the machine back.
echo "no journal record appeared; nothing was interrupted" >"$OUT/ABORTED"
cat "$OUT/setup.out" >>"$OUT/ABORTED" 2>/dev/null
sync
stop_daemon
systemctl start irlumed
exit 3

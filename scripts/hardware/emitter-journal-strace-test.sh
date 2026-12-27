#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Prove, from syscalls, that the undo record is DURABLE before the camera is
# written to.
#
#   sudo bash scripts/hardware/emitter-journal-strace-test.sh <worktree> [ir-node] [rgb-node]
#
# An fsync leaves no trace in the filesystem afterwards, so no test can observe
# it and "the code calls it" is not evidence it reached the right object in the
# right order. This traces the daemon through one `ir-setup` and reads the
# ordering off the syscall log:
#
#   openat(<record>.tmp) -> fsync(that fd) -> rename -> fsync(<store dir>)
#   ... and only then ioctl(<camera fd>, UVCIOC_CTRL_QUERY) carrying SET_CUR
#
# UVCIOC_CTRL_QUERY is _IOWR('u', 0x21, ...) = 0xc0107521 on 64-bit, which strace
# prints unrecognised as that number.
set -uo pipefail

TREE="${1:?usage: $0 <worktree> [ir-node] [rgb-node]}"
IR="${2:-/dev/video2}"
RGB="${3:-/dev/video0}"
OUT=""
SOCK="/run/irlume-strace-$$.sock"
STATE=""
MODELS=/usr/share/irlume/models
# Taken from the packaged unit rather than assumed: the ONNX runtime ships beside
# irlume on some installs and sits on the default search path on others, and a
# daemon that cannot find it never reaches its socket, which reads as a hung build.
ORT="${ORT_DYLIB_PATH:-$(systemctl cat irlumed 2>/dev/null |
    sed -n 's/^Environment="\?ORT_DYLIB_PATH=\([^"]*\)"\?$/\1/p' | head -1)}"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "  ok      $1"; }
bad() {
    fail=$((fail + 1))
    echo "  FAILED  $1"
    echo "            $2"
}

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
# Guard-free SET_CUR tool; the park value is read from THIS camera's GET_DEF.
# A daemon-based park no longer works: the stream guard restores what a capture
# applies, and a kill cannot land inside the microseconds between apply and
# restore (pt192).
XU_SET="$TREE/target/release/examples/xu_set"

verify_trusted_binary "$DAEMON" "irlumed" || exit 2
verify_trusted_binary "$CLI" "irlume" || exit 2
if [[ ! -e "$XU_SET" && ! -L "$XU_SET" ]]; then
    echo "$XU_SET is missing; build it first:" >&2
    echo "  cargo build --release -p irlume-camera --example xu_set" >&2
    exit 2
fi
verify_trusted_binary "$XU_SET" "xu_set" || exit 2

command -v strace >/dev/null 2>&1 || {
    echo "refusing: strace is required" >&2
    exit 2
}
strace_extra_args=()
strace_help="$(strace --help 2>&1 || true)"
if [[ "$strace_help" == *"--kill-on-exit"* ]]; then
    strace_extra_args=(--kill-on-exit)
fi

OUT="$(mktemp -d /tmp/irlume-strace.XXXXXX)" || exit 2
prepare_private_dir "$OUT" "transcript directory" || exit 2
STATE="$(mktemp -d /var/lib/irlume-stracetest.XXXXXX)" || exit 2
prepare_private_dir "$STATE" "private state directory" || exit 2
prepare_private_dir "$STATE/locks" "emitter lock directory" || exit 2
# A sandboxed state directory has no opt-in third-party PAD weights, and on a
# machine whose settings.conf enables one the daemon stops during startup instead
# of reaching its socket. Point at the real ones; the subject here is the
# emitter, not the models.
if [[ ! -L /var/lib/irlume/models-thirdparty && -d /var/lib/irlume/models-thirdparty ]]; then
    ln -sfn /var/lib/irlume/models-thirdparty "$STATE/models-thirdparty"
fi

daemon_pid=""
irlumed_was_active=""
cleanup() {
    if [[ -n "$daemon_pid" ]]; then
        pkill -KILL -P "$daemon_pid" 2>/dev/null || true
        kill -KILL "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
        daemon_pid=""
    fi
    rm -f "$SOCK"
    if [[ -n "$STATE" && ! -L "$STATE" && -d "$STATE" ]]; then
        local has_unresolved=0 jdir="" jentries=""
        for jdir in "$STATE/ir-emitter-journal" "$STATE/ir-emitter-stream"; do
            if [[ -L "$jdir" ]]; then
                has_unresolved=1
                break
            elif [[ -d "$jdir" ]]; then
                if ! jentries="$(find "$jdir" -mindepth 1 -maxdepth 1 -print 2>/dev/null)" || [[ -n "$jentries" ]]; then
                    has_unresolved=1
                    break
                fi
            elif [[ -e "$jdir" ]]; then
                has_unresolved=1
                break
            fi
        done
        if (( has_unresolved )); then
            echo "WARNING: retaining $STATE because unresolved emitter undo records remain; recover manually before removing it" >&2
        else
            rm -rf -- "$STATE"
        fi
    fi
    if [[ "${irlumed_was_active:-}" == active ]]; then
        systemctl start irlumed 2>/dev/null
        echo "  (packaged irlumed: $(systemctl is-active irlumed))"
    fi
}
trap cleanup EXIT
irlumed_was_active="$(systemctl is-active irlumed 2>/dev/null || true)"
systemctl stop irlumed 2>/dev/null
sleep 1

start_daemon() { # $1 = tag, $2 = override, $3 = "strace" to trace it
    local -a pre=()
    local -a ort_env=()
    prepare_private_dir "$STATE/locks" "emitter lock directory" || return 1
    rm -f "$SOCK"
    # `write` is traced too, which is the trick that makes this readable: the
    # daemon's own `IRLUME_LOG_EMITTER_WRITES` lines go to stderr, so they land
    # in the SAME syscall stream, in order, and name which XU query each ioctl
    # is. Every extension-unit request uses one ioctl number, so the trace alone
    # cannot tell a GET from a SET.
    if [ "${3:-}" = strace ]; then
        # One quoted element: the comma list is strace's argument, not shell
        # array syntax. Use --kill-on-exit when supported (strace >= 6.6);
        # stop_daemon/cleanup still signal child tracees on older strace builds.
        local syscalls="trace=openat,fsync,fdatasync,rename,unlink,unlinkat,ioctl,write"
        pre=(strace)
        if (( ${#strace_extra_args[@]} > 0 )); then
            pre+=("${strace_extra_args[@]}")
        fi
        pre+=(-f -y -o "$OUT/trace.log" -s 120 -e "$syscalls")
    fi
    if [[ -n "$ORT" ]]; then
        ort_env=(ORT_DYLIB_PATH="$ORT")
    fi
    env IRLUME_SOCKET="$SOCK" IRLUME_STATE_DIR="$STATE" \
        IRLUME_IR_EMITTER_CONF="$STATE/ir_emitter.conf" \
        IRLUME_EMITTER_LOCK_DIR="$STATE/locks" \
        IRLUME_RGB_DEVICE="$RGB" IRLUME_IR_DEVICE="$IR" \
        IRLUME_IR_EMITTER="$2" IRLUME_LOG_EMITTER_WRITES=1 \
        IRLUME_DET_MODEL="$MODELS/face_detection_yunet_2023mar.onnx" \
        IRLUME_MODEL="$MODELS/glintr100.onnx" \
        IRLUME_MESH_MODEL="$MODELS/face_landmark.onnx" \
        IRLUME_BLAZE_MODEL="$MODELS/blaze_face_short_range.onnx" \
        "${ort_env[@]}" \
        "${pre[@]}" "$DAEMON" >"$OUT/daemon-$1.log" 2>&1 &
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
        # Signal traced child processes (irlumed under strace) first so irlumed
        # exits cleanly and strace flushes trace.log before terminating.
        if ! pkill -TERM -P "$daemon_pid" 2>/dev/null; then
            kill -TERM "$daemon_pid" 2>/dev/null || true
        fi
        local wait_ticks=0
        while kill -0 "$daemon_pid" 2>/dev/null && (( wait_ticks < 50 )); do
            sleep 0.1
            wait_ticks=$((wait_ticks + 1))
        done
        if kill -0 "$daemon_pid" 2>/dev/null; then
            kill -TERM "$daemon_pid" 2>/dev/null || true
            sleep 0.2
            pkill -KILL -P "$daemon_pid" 2>/dev/null || true
            kill -KILL "$daemon_pid" 2>/dev/null || true
        fi
        wait "$daemon_pid" 2>/dev/null || true
        daemon_pid=""
    fi
}

# The extension unit is DERIVED, not assumed. This script was written against a
# NexiGo (unit 4) and hardcoded it; on a camera whose Microsoft XU is unit 14 the
# override is refused outright and the run dies at the park step with nothing to
# say why. The same hardcoding in the hardware script was worse, because there it
# failed silently.
echo "=== which extension unit does this camera publish ==="
start_daemon probe off || {
    echo "daemon would not start for the probe"
    tail -20 "$OUT/daemon-probe.log"
    exit 2
}
IRLUME_SOCKET="$SOCK" "$CLI" ir-setup --dry-run \
    >"$OUT/units.txt" 2>&1
stop_daemon
sed 's/^/    /' "$OUT/units.txt"
UNIT=$(sed -n 's/.*unit \([0-9]*\) (Microsoft camera control).*/\1/p' "$OUT/units.txt" | head -1)
SEL=$(sed -n 's/.*unit '"${UNIT:-x}"' (Microsoft camera control): advertises \[\(0x[0-9a-f]*\).*/\1/p' \
    "$OUT/units.txt" | head -1)
if [ -z "$UNIT" ] || [ -z "$SEL" ]; then
    echo "refusing: no Microsoft camera-control unit on this camera; nothing here applies"
    exit 2
fi
SEL=$((SEL))
echo "    Microsoft XU: unit $UNIT, first advertised selector $SEL"

echo "=== park the control so discovery has something to explore ==="
"$XU_SET" "$IR" "$UNIT" "$SEL" def 2>&1 | sed 's/^/    /' || {
    echo "refusing: the control could not be parked"
    exit 2
}

echo "=== trace one ir-setup ==="
start_daemon traced off strace || {
    echo "traced daemon would not start"
    tail -20 "$OUT/daemon-traced.log"
    exit 2
}
IRLUME_SOCKET="$SOCK" "$CLI" ir-setup 2>&1 | sed 's/^/    /'
stop_daemon
sleep 1

echo "=== the ordering, from syscalls ==="
# strace -y annotates every fd with its path, so no fd bookkeeping is needed.
grep -nE 'ir-emitter-journal|UVCIOC|irlume: SET_CUR|irlume: journal' "$OUT/trace.log" |
    grep -vE 'ENOENT|resumed' >"$OUT/relevant.log"
sed -n '1,25p' "$OUT/relevant.log" | sed 's/^/    /'

# The record's own fsync, the store directory's fsync, and the first XU ioctl.
rec_fsync=$(grep -nE 'fsync\([0-9]+<.*ir-emitter-journal/.*tmp' "$OUT/relevant.log" | head -1 | cut -d: -f1)
dir_fsync=$(grep -nE 'fsync\([0-9]+<.*ir-emitter-journal>' "$OUT/relevant.log" | head -1 | cut -d: -f1)
# The first WRITE, not the first extension-unit request. The reads that precede
# it are not merely allowed before the record, they are REQUIRED: the original
# cannot be recorded until GET_CUR has answered. An earlier version of this
# script compared against the first ioctl of any kind and reported correct
# behaviour as a failure, which is the third time an assertion here has been
# wrong before the product was.
first_xu=$(grep -n 'irlume: SET_CUR' "$OUT/relevant.log" | head -1 | cut -d: -f1)

if [ -z "$first_xu" ]; then
    echo "  NOT EXERCISED  no SET_CUR was traced; nothing to order the record against"
    fail=1
else
    # `cond && ok || bad` also runs bad when ok fails, which is the SC2015 trap
    # the container suite in this directory documents. if/else, every time.
    if [ -n "$rec_fsync" ]; then
        ok "the record's own bytes are fsynced (line $rec_fsync)"
    else
        bad "the record was never fsynced" "no fsync on a journal temp file"
    fi
    if [ -n "$dir_fsync" ]; then
        ok "the store directory is fsynced (line $dir_fsync)"
    else
        bad "the store directory was never fsynced" "the rename could be lost"
    fi
    if [ -n "$rec_fsync" ] && [ "$rec_fsync" -lt "$first_xu" ]; then
        ok "the record is durable BEFORE the first SET_CUR ($rec_fsync < $first_xu)"
    else
        bad "the record is not durable before the camera is written to" \
            "record fsync at ${rec_fsync:-none}, first SET_CUR at $first_xu"
    fi
    if [ -n "$dir_fsync" ] && [ "$dir_fsync" -lt "$first_xu" ]; then
        ok "the directory entry is durable before it too ($dir_fsync < $first_xu)"
    else
        bad "the directory entry is not durable before the camera is written to" \
            "dir fsync at ${dir_fsync:-none}, first SET_CUR at $first_xu"
    fi
fi

echo
echo "$pass passed, $fail failed"
echo "full trace in $OUT/trace.log"
[ "$fail" -eq 0 ]

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Install the irlume daemon + CLI on this host from a built repo checkout.
# Cross-distro (Fedora/Arch/Debian-family): installs binaries, models, systemd
# service and socket units, tmpfiles, polkit, desktop integration, camera
# profiles, conditional AppArmor policy, LightDM integration, and the
# retry-reset PAM service if missing, then enables or restarts services.
# Enabling face auth on existing login PAM stacks remains a separate,
# distro-specific step. Run as root from the repo root,
# passing the concrete versioned ONNX Runtime shared object (not a symlink):
#   sudo bash scripts/install-host.sh --ort /path/to/libonnxruntime.so.1.32.0
set -euo pipefail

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

ORT=""
CLI_TARGET_DIR=""
CLI_TARGET=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ort)
            [[ $# -ge 2 ]] || { echo "missing value for --ort" >&2; exit 2; }
            ORT="$2"
            shift 2
            ;;
        --target-dir)
            [[ $# -ge 2 && -n "$2" ]] || { echo "missing value for --target-dir" >&2; exit 2; }
            CLI_TARGET_DIR="$2"
            shift 2
            ;;
        --target)
            [[ $# -ge 2 && -n "$2" ]] || { echo "missing value for --target" >&2; exit 2; }
            CLI_TARGET="$2"
            shift 2
            ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done
[[ -n "$ORT" && ! -L "$ORT" && -f "$ORT" ]] || {
    echo "need --ort <path> pointing to the concrete versioned shared object (e.g. /path/to/libonnxruntime.so.1.32.0, not the libonnxruntime.so symlink); found: '$ORT'" >&2
    exit 2
}

REPO="$(cd "$(dirname "$0")/.." && pwd)"

# Verify a single existing directory is real (not a symlink), owned by root, and
# neither group-writable nor world-writable ((mode & 0022) == 0).
verify_single_trusted_dir() {
    local dir="$1" label="${2:-$1}" uid="" mode_oct="" mode_val=0
    if [[ -L "$dir" || ! -d "$dir" ]]; then
        echo "refusing symlink or non-directory at $dir (required for $label)" >&2
        exit 1
    fi
    uid="$(stat -c %u -- "$dir")" || {
        echo "failed to stat owner of $dir" >&2
        exit 1
    }
    mode_oct="$(stat -c %a -- "$dir")" || {
        echo "failed to stat mode of $dir" >&2
        exit 1
    }
    mode_val=$((8#$mode_oct))
    if (( uid != 0 )); then
        echo "refusing non-root-owned directory $dir (uid $uid, mode $mode_oct; required for $label)" >&2
        exit 1
    fi
    if (( (mode_val & 0022) != 0 )); then
        cat >&2 <<EOF
refusing group-writable or world-writable directory $dir (mode $mode_oct, uid $uid; required for $label).
A non-root group member (for example 'staff' on Debian/Ubuntu where /usr/local is 2775 root:staff) could replace root-executed binaries, libraries, models, or desktop entries (local privilege escalation).
Tighten ownership/mode to root-only (e.g. 'chown root:root "$dir" && chmod 0755 "$dir"') or install via a system package instead.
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
        echo "expected absolute path for ancestor validation: $target" >&2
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
        echo "expected absolute library directory path: $target" >&2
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
                echo "refusing symlink at $cur (required for $label)" >&2
                exit 1
            fi
            link_uid="$(stat -c %u -- "$cur")" || {
                echo "failed to stat symlink owner of $cur" >&2
                exit 1
            }
            if (( link_uid != 0 )); then
                echo "refusing non-root-owned symlink $cur (uid $link_uid; required for $label)" >&2
                exit 1
            fi
            if ! resolved="$(realpath -e -- "$cur")"; then
                echo "refusing broken symlink $cur (required for $label)" >&2
                exit 1
            fi
            verify_trusted_dir_chain "$resolved" "$label"
        else
            verify_single_trusted_dir "$cur" "$label"
        fi
    done
    if ! resolved="$(realpath -e -- "$target")"; then
        echo "failed to resolve library directory $target" >&2
        exit 1
    fi
    verify_trusted_dir_chain "$resolved" "$label"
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
                install -d -m "$mode" "$cur"
                chmod "$mode" "$cur"
                if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
                    chown root:root "$cur"
                fi
            else
                install -d -m 0755 "$cur"
                chmod 0755 "$cur"
                if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
                    chown root:root "$cur"
                fi
            fi
        fi
        verify_single_trusted_dir "$cur" "$target"
    done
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
            echo "refusing untrusted in-repo Cargo config $cfg ($reason)" >&2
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
        echo "unreadable Cargo config: $cfg" >&2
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
        echo "failed to parse [build] settings in $cfg ($out); pass --target-dir / --target explicitly" >&2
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

CARGO_BUILD_TARGET_EFFECTIVE=""
CARGO_RELEASE_DIR=""
resolve_cargo_release_dir() {
    local target_dir="" target_triple="" multi_target=0
    local walk="$REPO" cfg="" base_dir="" base_parent="" candidate="" triple=""
    local repo_uid="" is_repo=0
    local -a triple_hits=()

    repo_uid="$(stat -c %u -- "$REPO")" || {
        echo "failed to stat owner of $REPO" >&2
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
                    echo "refusing symlinked in-repo Cargo config dir $walk/.cargo" >&2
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
        echo "Cargo config specifies multiple [build].target triples; pass --target <triple> or CARGO_BUILD_TARGET=<triple>" >&2
        exit 1
    fi
    if [[ -n "$target_triple" ]]; then
        if [[ "$target_triple" == "." || "$target_triple" == ".." || ! "$target_triple" =~ ^[A-Za-z0-9._-]+$ ]]; then
            echo "invalid Cargo target triple '$target_triple'" >&2
            exit 1
        fi
        CARGO_BUILD_TARGET_EFFECTIVE="$target_triple"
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
            echo "ambiguous Cargo release artifacts in both $target_dir/release and target triple(s) (${triple_hits[*]}); pass --target <triple> or CARGO_BUILD_TARGET=<triple>, or remove stale artifacts" >&2
            exit 1
        fi
        echo "missing $target_dir/release/irlumed; found target-specific artifacts for (${triple_hits[*]}); pass --target <triple> or CARGO_BUILD_TARGET=<triple>" >&2
        exit 1
    fi
    CARGO_RELEASE_DIR="$target_dir/release"
}

resolve_cargo_release_dir
for b in irlumed irlume irlume-password-verify libpam_irlume.so libpam_irlume_view.so; do
    [[ ! -L "$CARGO_RELEASE_DIR/$b" && -f "$CARGO_RELEASE_DIR/$b" ]] || {
        echo "missing or non-regular $CARGO_RELEASE_DIR/$b; build first" >&2
        exit 1
    }
done
MODELS=(
    face_detection_yunet_2023mar.onnx
    glintr100.onnx
    face_landmark.onnx
    blaze_face_short_range.onnx
    liveness_vit.onnx
    flir.onnx
)
for m in "${MODELS[@]}"; do
    [[ ! -L "$REPO/models/$m" && -f "$REPO/models/$m" ]] || {
        echo "missing or non-regular $REPO/models/$m" >&2
        exit 1
    }
done

# Mesh default: the production default is the native face_landmarks_detector
# .tflite (#315), which needs a TFLite C runtime on this host. Probe the same
# candidate paths the daemon's resolver uses, and probe them THROUGH that
# resolver (a truncated or wrong-architecture .so is still a regular file,
# so -f alone would write a unit whose daemon cannot start); without a
# loadable runtime, fall back to the ONNX conversion.
TFLITE_PROBE="$CARGO_RELEASE_DIR/examples/tflite_runtime_probe"
[[ ! -L "$TFLITE_PROBE" && -f "$TFLITE_PROBE" && -x "$TFLITE_PROBE" ]] || {
    if [[ -n "$CARGO_BUILD_TARGET_EFFECTIVE" ]]; then
        echo "missing $TFLITE_PROBE; build with: cargo build --release --target $CARGO_BUILD_TARGET_EFFECTIVE -p irlume-vision --example tflite_runtime_probe" >&2
    else
        echo "missing $TFLITE_PROBE; build with: cargo build --release -p irlume-vision --example tflite_runtime_probe" >&2
    fi
    exit 1
}
MESH_NAME="face_landmark.onnx"
for lib in /usr/share/irlume/tflite/libtensorflowlite_c.so \
           /usr/lib64/libtensorflowlite_c.so \
           /usr/lib/libtensorflowlite_c.so \
           /usr/lib/x86_64-linux-gnu/libtensorflowlite_c.so; do
    [[ -f "$lib" ]] || continue
    if "$TFLITE_PROBE" "$lib"; then
        MESH_NAME="face_landmarks_detector.tflite"
        [[ ! -L "$REPO/models/$MESH_NAME" && -f "$REPO/models/$MESH_NAME" ]] || {
            echo "missing or non-regular $REPO/models/$MESH_NAME (run scripts/fetch-models.sh)" >&2
            exit 1
        }
        break
    fi
    echo "TFLite runtime exists but is not loadable, skipping: $lib" >&2
done
if [[ "$MESH_NAME" == *.onnx ]]; then
    echo "no loadable TFLite runtime found; mesh stays on the ONNX conversion (production default is the .tflite, see scripts/build-tflite-runtime.sh)"
fi

# Verify any companion ONNX Runtime shared library next to --ort before writing.
ORT_COMPANION="$(dirname "$ORT")/libonnxruntime_providers_shared.so"
if [[ -e "$ORT_COMPANION" || -L "$ORT_COMPANION" ]]; then
    if [[ -L "$ORT_COMPANION" || ! -f "$ORT_COMPANION" ]]; then
        echo "refusing non-regular companion runtime: $ORT_COMPANION" >&2
        exit 1
    fi
fi

# Parse systemd Environment= value into whitespace-separated tokens, honoring
# single quotes, double quotes, and backslash escapes. Fails closed on malformed
# quoting so a legacy IRLUME_STATE_DIR cannot slip past the migration guard.
parse_systemd_env_tokens() {
    local input="$1"
    local i=0 len=${#input} ch next tok="" quote="" in_tok=0 bs="\\"
    PARSED_ENV_TOKENS=()
    while (( i < len )); do
        ch="${input:i:1}"
        if [[ -z "$quote" ]]; then
            if [[ "$ch" =~ [[:space:]] ]]; then
                if (( in_tok )); then
                    PARSED_ENV_TOKENS+=("$tok")
                    tok=""
                    in_tok=0
                fi
                i=$((i + 1))
                continue
            fi
            in_tok=1
            if [[ "$ch" == '"' || "$ch" == "'" ]]; then
                quote="$ch"
                i=$((i + 1))
                continue
            fi
            if [[ "$ch" == "$bs" ]]; then
                if (( i + 1 >= len )); then
                    return 1
                fi
                next="${input:i+1:1}"
                tok+="$next"
                i=$((i + 2))
                continue
            fi
            tok+="$ch"
            i=$((i + 1))
        elif [[ "$quote" == "'" ]]; then
            if [[ "$ch" == "'" ]]; then
                quote=""
                i=$((i + 1))
            elif [[ "$ch" == "$bs" ]]; then
                if (( i + 1 >= len )); then
                    return 1
                fi
                next="${input:i+1:1}"
                tok+="$next"
                i=$((i + 2))
            else
                tok+="$ch"
                i=$((i + 1))
            fi
        else
            if [[ "$ch" == '"' ]]; then
                quote=""
                i=$((i + 1))
            elif [[ "$ch" == "$bs" ]]; then
                if (( i + 1 >= len )); then
                    return 1
                fi
                next="${input:i+1:1}"
                case "$next" in
                    '"'|"$bs") tok+="$next" ;;
                    n) tok+=$'\n' ;;
                    t) tok+=$'\t' ;;
                    r) tok+=$'\r' ;;
                    *) tok+="${bs}${next}" ;;
                esac
                i=$((i + 2))
            else
                tok+="$ch"
                i=$((i + 1))
            fi
        fi
    done
    if [[ -n "$quote" ]]; then
        return 1
    fi
    if (( in_tok )); then
        PARSED_ENV_TOKENS+=("$tok")
    fi
    return 0
}

# Unescape systemd literal %% -> % and refuse any other specifier (%p, %i, %t,
# trailing %, etc.), matching crates/irlume-cli/src/uninstall/unit_environment.rs.
resolve_systemd_specifiers() {
    local input="$1"
    local i=0 len=${#input} ch next out=""
    RESOLVED_SPECIFIER_TEXT=""
    while (( i < len )); do
        ch="${input:i:1}"
        if [[ "$ch" == "%" ]]; then
            if (( i + 1 >= len )); then
                return 1
            fi
            next="${input:i+1:1}"
            if [[ "$next" != "%" ]]; then
                return 1
            fi
            out+="%"
            i=$((i + 2))
        else
            out+="$ch"
            i=$((i + 1))
        fi
    done
    RESOLVED_SPECIFIER_TEXT="$out"
    return 0
}

# Unquote a systemd EnvironmentFile= assignment value (matching single or double
# quotes, or unquoted text). Fails closed on unclosed quotes.
parse_envfile_value() {
    local val="$1" bs="\\"
    # Trim leading and trailing horizontal whitespace.
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    if [[ -z "$val" ]]; then
        PARSED_ENVFILE_VALUE=""
        return 0
    fi
    local first="${val:0:1}"
    if [[ "$first" == '"' || "$first" == "'" ]]; then
        if (( ${#val} < 2 )) || [[ "${val: -1}" != "$first" ]]; then
            return 1
        fi
        local inner="${val:1:${#val}-2}"
        if [[ "$first" == "'" ]]; then
            PARSED_ENVFILE_VALUE="$inner"
            return 0
        fi
        local i=0 len=${#inner} ch next out=""
        while (( i < len )); do
            ch="${inner:i:1}"
            if [[ "$ch" == "$bs" ]]; then
                if (( i + 1 >= len )); then
                    return 1
                fi
                next="${inner:i+1:1}"
                case "$next" in
                    '"'|"$bs") out+="$next" ;;
                    n) out+=$'\n' ;;
                    t) out+=$'\t' ;;
                    r) out+=$'\r' ;;
                    *) out+="${bs}${next}" ;;
                esac
                i=$((i + 2))
            elif [[ "$ch" == '"' ]]; then
                return 1
            else
                out+="$ch"
                i=$((i + 1))
            fi
        done
        PARSED_ENVFILE_VALUE="$out"
        return 0
    fi
    PARSED_ENVFILE_VALUE="$val"
    return 0
}

# Inspect a single systemd unit or drop-in file for [Service] Environment= and
# EnvironmentFile= entries, updating UNIT_* and (for drop-ins) DROPIN_* state.
inspect_systemd_unit_file() {
    local file="$1" is_dropin="${2:-0}"
    local section="" line="" raw="" trimmed="" key="" val="" tok="" env_key="" env_val="" bs="\\"
    local continuing=0
    while IFS= read -r raw || [[ -n "$raw" ]]; do
        raw="${raw%$'\r'}"
        trimmed="${raw#"${raw%%[![:space:]]*}"}"
        if (( continuing )); then
            # systemd ignores comment lines inside backslash continuations.
            if [[ "$trimmed" == '#'* || "$trimmed" == ';'* ]]; then
                continue
            fi
            line+=" $raw"
        else
            if [[ -z "$trimmed" || "$trimmed" == '#'* || "$trimmed" == ';'* ]]; then
                continue
            fi
            line="$raw"
        fi
        if [[ "$line" == *"$bs" ]]; then
            line="${line%"$bs"}"
            continuing=1
            continue
        fi
        continuing=0
        if [[ "$line" =~ ^[[:space:]]*\[([^]]+)\][[:space:]]*$ ]]; then
            section="${BASH_REMATCH[1]}"
        elif [[ "$section" == "Service" ]] && [[ "$line" =~ ^[[:space:]]*(Environment|EnvironmentFile)[[:space:]]*=(.*)$ ]]; then
            key="${BASH_REMATCH[1]}"
            val="${BASH_REMATCH[2]}"
            val="${val#"${val%%[![:space:]]*}"}"
            if [[ "$key" == "Environment" ]]; then
                if [[ -z "${val%"${val##*[![:space:]]}"}" ]]; then
                    UNIT_ENV_STATE_DIR=""
                    if (( is_dropin )); then
                        DROPIN_ENV_STATE_DIR=""
                        DROPIN_ENV_STATE_SOURCE=""
                    fi
                else
                    if ! parse_systemd_env_tokens "$val"; then
                        echo "refusing to switch IRLUME_STATE_DIR: failed to parse Environment= in $file" >&2
                        exit 1
                    fi
                    for tok in "${PARSED_ENV_TOKENS[@]}"; do
                        if [[ "$tok" == *=* ]]; then
                            env_key="${tok%%=*}"
                            env_val="${tok#*=}"
                            if ! resolve_systemd_specifiers "$env_key"; then
                                echo "refusing to switch IRLUME_STATE_DIR: unresolved systemd specifier in Environment= variable name in $file" >&2
                                exit 1
                            fi
                            env_key="$RESOLVED_SPECIFIER_TEXT"
                            if [[ "$env_key" == "IRLUME_STATE_DIR" ]]; then
                                if ! resolve_systemd_specifiers "$env_val"; then
                                    echo "refusing to switch IRLUME_STATE_DIR: unresolved systemd specifier in Environment= IRLUME_STATE_DIR in $file" >&2
                                    exit 1
                                fi
                                UNIT_ENV_STATE_DIR="$RESOLVED_SPECIFIER_TEXT"
                                if (( is_dropin )); then
                                    DROPIN_ENV_STATE_DIR="$RESOLVED_SPECIFIER_TEXT"
                                    DROPIN_ENV_STATE_SOURCE="$file"
                                fi
                            fi
                        elif [[ "$tok" == *%* ]]; then
                            if ! resolve_systemd_specifiers "$tok"; then
                                echo "refusing to switch IRLUME_STATE_DIR: unresolved systemd specifier in Environment= in $file" >&2
                                exit 1
                            fi
                        fi
                    done
                fi
            else
                val="${val%"${val##*[![:space:]]}"}"
                if [[ -z "$val" ]]; then
                    UNIT_ENV_FILES=()
                    if (( is_dropin )); then
                        DROPIN_ENV_FILES=()
                        DROPIN_ENV_FILE_SOURCES=()
                    fi
                else
                    UNIT_ENV_FILES+=("$val")
                    if (( is_dropin )); then
                        DROPIN_ENV_FILES+=("$val")
                        DROPIN_ENV_FILE_SOURCES+=("$file")
                    fi
                fi
            fi
        fi
        line=""
    done < "$file"
    if (( continuing )); then
        echo "refusing to switch IRLUME_STATE_DIR: truncated line continuation in $file" >&2
        exit 1
    fi
}

# Inspect an EnvironmentFile= target for IRLUME_STATE_DIR assignments.
# Sets ENVFILE_SET_STATE_DIR=1 and ENVFILE_STATE_DIR=<value> when assigned.
inspect_systemd_env_file() {
    local spec="$1" optional=0 path="" raw="" line="" trimmed="" continuing=0 bs="\\"
    ENVFILE_SET_STATE_DIR=0
    ENVFILE_STATE_DIR=""
    if ! resolve_systemd_specifiers "$spec"; then
        echo "refusing to switch IRLUME_STATE_DIR: unresolved systemd specifier in EnvironmentFile= value '$spec'" >&2
        exit 1
    fi
    spec="$RESOLVED_SPECIFIER_TEXT"
    if [[ "$spec" == -* ]]; then
        optional=1
        spec="${spec#-}"
    fi
    if ! parse_envfile_value "$spec"; then
        echo "refusing to switch IRLUME_STATE_DIR: malformed EnvironmentFile= value '$spec'" >&2
        exit 1
    fi
    path="$PARSED_ENVFILE_VALUE"
    if [[ "$path" != /* ]]; then
        echo "refusing to switch IRLUME_STATE_DIR: non-absolute EnvironmentFile= path '$path'" >&2
        exit 1
    fi
    if [[ "$path" == *'*'* || "$path" == *'?'* || "$path" == *'['* ]]; then
        echo "refusing to switch IRLUME_STATE_DIR: globbed EnvironmentFile= path '$path' requires manual inspection" >&2
        exit 1
    fi
    if [[ ! -e "$path" && ! -L "$path" ]]; then
        if (( optional )); then
            return 0
        fi
        echo "refusing to switch IRLUME_STATE_DIR: missing EnvironmentFile $path" >&2
        exit 1
    fi
    if [[ -L "$path" || ! -f "$path" || ! -r "$path" ]]; then
        echo "refusing to switch IRLUME_STATE_DIR: unreadable or non-regular EnvironmentFile $path" >&2
        exit 1
    fi
    while IFS= read -r raw || [[ -n "$raw" ]]; do
        raw="${raw%$'\r'}"
        trimmed="${raw#"${raw%%[![:space:]]*}"}"
        if (( continuing )); then
            line+="$raw"
        else
            if [[ -z "$trimmed" || "$trimmed" == '#'* || "$trimmed" == ';'* ]]; then
                continue
            fi
            line="$trimmed"
        fi
        if [[ "$line" == *"$bs" ]]; then
            line="${line%"$bs"}"
            continuing=1
            continue
        fi
        continuing=0
        if [[ "$line" =~ ^IRLUME_STATE_DIR[[:space:]]*=(.*)$ ]]; then
            if ! parse_envfile_value "${BASH_REMATCH[1]}"; then
                echo "refusing to switch IRLUME_STATE_DIR: malformed assignment in EnvironmentFile $path" >&2
                exit 1
            fi
            ENVFILE_SET_STATE_DIR=1
            ENVFILE_STATE_DIR="$PARSED_ENVFILE_VALUE"
        fi
        line=""
    done < "$path"
    if (( continuing )); then
        echo "refusing to switch IRLUME_STATE_DIR: truncated line continuation in EnvironmentFile $path" >&2
        exit 1
    fi
}

normalize_state_dir() {
    local val="$1" label="$2"
    if [[ -z "$val" ]]; then
        NORMALIZED_STATE_DIR=""
        return 0
    fi
    if [[ "$val" != /* ]]; then
        echo "refusing to switch IRLUME_STATE_DIR: non-absolute $label '$val'" >&2
        exit 1
    fi
    while [[ "$val" != "/" && "$val" == */ ]]; do
        val="${val%/}"
    done
    NORMALIZED_STATE_DIR="$val"
}

# Refuse to silently strand enrollments or sealed keyring tokens if the
# effective existing irlumed.service configuration (unit file, systemd drop-ins,
# or EnvironmentFile=) points at a non-empty legacy IRLUME_STATE_DIR whose state
# has not been verified as migrated to /var/lib/irlume, or if a systemd drop-in
# would re-apply a non-/var/lib/irlume IRLUME_STATE_DIR over the new unit.
UNIT_ENV_STATE_DIR=""
UNIT_ENV_FILES=()
UNIT_EFFECTIVE_STATE_DIR=""
DROPIN_ENV_STATE_DIR=""
DROPIN_ENV_STATE_SOURCE=""
DROPIN_ENV_FILES=()
DROPIN_ENV_FILE_SOURCES=()
DROPIN_EFFECTIVE_STATE_DIR=""
DROPIN_EFFECTIVE_SOURCE=""

SYSTEMD_UNIT_DIRS=()
for candidate_dir in \
    /etc/systemd/system \
    /run/systemd/system \
    /usr/local/lib/systemd/system \
    /usr/lib/systemd/system \
    /lib/systemd/system; do
    [[ -d "$candidate_dir" ]] || continue
    dup_dir=0
    for seen_dir in "${SYSTEMD_UNIT_DIRS[@]}"; do
        if [[ "$candidate_dir" -ef "$seen_dir" ]]; then
            dup_dir=1
            break
        fi
    done
    (( dup_dir )) || SYSTEMD_UNIT_DIRS+=("$candidate_dir")
done

base_unit=""
for udir in "${SYSTEMD_UNIT_DIRS[@]}"; do
    candidate="$udir/irlumed.service"
    if [[ -e "$candidate" || -L "$candidate" ]]; then
        if [[ -L "$candidate" ]]; then
            if [[ "$(readlink "$candidate")" == "/dev/null" ]]; then
                base_unit=""
                break
            fi
            echo "refusing symlink unit file at $candidate" >&2
            exit 1
        fi
        if [[ ! -f "$candidate" || ! -r "$candidate" ]]; then
            echo "refusing unreadable or non-regular unit file at $candidate" >&2
            exit 1
        fi
        base_unit="$candidate"
        break
    fi
done
if [[ -n "$base_unit" ]]; then
    inspect_systemd_unit_file "$base_unit" 0
fi

dropin_names_raw=()
for udir in "${SYSTEMD_UNIT_DIRS[@]}"; do
    ddir="$udir/irlumed.service.d"
    if [[ ! -e "$ddir" && ! -L "$ddir" ]]; then
        continue
    fi
    if [[ -L "$ddir" || ! -d "$ddir" || ! -r "$ddir" || ! -x "$ddir" ]]; then
        echo "refusing unreadable or non-directory systemd drop-in dir $ddir" >&2
        exit 1
    fi
    for conf in "$ddir"/*.conf; do
        [[ -e "$conf" || -L "$conf" ]] || continue
        dropin_names_raw+=("$(basename "$conf")")
    done
done
if (( ${#dropin_names_raw[@]} )); then
    mapfile -t dropin_names < <(printf '%s\n' "${dropin_names_raw[@]}" | LC_ALL=C sort -u)
    for dname in "${dropin_names[@]}"; do
        chosen=""
        for udir in "${SYSTEMD_UNIT_DIRS[@]}"; do
            ddir="$udir/irlumed.service.d"
            if [[ -e "$ddir/$dname" || -L "$ddir/$dname" ]]; then
                chosen="$ddir/$dname"
                break
            fi
        done
        [[ -n "$chosen" ]] || continue
        if [[ -L "$chosen" ]]; then
            if [[ "$(readlink "$chosen")" == "/dev/null" ]]; then
                continue
            fi
            echo "refusing symlink systemd drop-in $chosen" >&2
            exit 1
        fi
        if [[ ! -f "$chosen" || ! -r "$chosen" ]]; then
            echo "refusing unreadable or non-regular systemd drop-in $chosen" >&2
            exit 1
        fi
        inspect_systemd_unit_file "$chosen" 1
    done
fi

UNIT_EFFECTIVE_STATE_DIR="$UNIT_ENV_STATE_DIR"
for env_spec in "${UNIT_ENV_FILES[@]}"; do
    inspect_systemd_env_file "$env_spec"
    if (( ENVFILE_SET_STATE_DIR )); then
        UNIT_EFFECTIVE_STATE_DIR="$ENVFILE_STATE_DIR"
    fi
done

DROPIN_EFFECTIVE_STATE_DIR="$DROPIN_ENV_STATE_DIR"
DROPIN_EFFECTIVE_SOURCE="$DROPIN_ENV_STATE_SOURCE"
for i in "${!DROPIN_ENV_FILES[@]}"; do
    inspect_systemd_env_file "${DROPIN_ENV_FILES[$i]}"
    if (( ENVFILE_SET_STATE_DIR )); then
        DROPIN_EFFECTIVE_STATE_DIR="$ENVFILE_STATE_DIR"
        DROPIN_EFFECTIVE_SOURCE="${DROPIN_ENV_FILE_SOURCES[$i]} (EnvironmentFile=${DROPIN_ENV_FILES[$i]})"
    fi
done

normalize_state_dir "$UNIT_EFFECTIVE_STATE_DIR" "IRLUME_STATE_DIR"
existing_state_dir="$NORMALIZED_STATE_DIR"
normalize_state_dir "$DROPIN_EFFECTIVE_STATE_DIR" "drop-in IRLUME_STATE_DIR"
dropin_state_dir="$NORMALIZED_STATE_DIR"

print_migration_refusal() {
    local legacy_dir="$1" reason="$2"
    cat >&2 <<EOF
refusing to switch IRLUME_STATE_DIR from existing non-empty state directory
  $legacy_dir
to /var/lib/irlume because existing enrollments or keyring tokens would be stranded
($reason).

Migrate state manually before re-running scripts/install-host.sh:
  1. Stop the daemon:            sudo systemctl stop irlumed.service
  2. Inspect for symlinks:       sudo find "$legacy_dir" -type l
  3. Create /var/lib/irlume:     sudo install -d -m0700 -o root -g root /var/lib/irlume
  4. Copy regular state files:   sudo cp -a --no-dereference "$legacy_dir"/. /var/lib/irlume/
  5. Verify ownership/mode:      sudo chown -R root:root /var/lib/irlume && sudo chmod 0700 /var/lib/irlume
  6. Re-run scripts/install-host.sh --ort <path-to-libonnxruntime.so.X.Y.Z>
EOF
    exit 1
}

print_conflict_refusal() {
    local legacy_dir="$1" reason="$2"
    cat >&2 <<EOF
refusing to switch IRLUME_STATE_DIR from existing non-empty state directory
  $legacy_dir
to /var/lib/irlume because existing enrollments or keyring tokens would be stranded
or overwritten ($reason).

Do NOT blindly copy "$legacy_dir" over /var/lib/irlume, as that can overwrite
newer state already in /var/lib/irlume. Reconcile state manually before
re-running scripts/install-host.sh:
  1. Stop the daemon:            sudo systemctl stop irlumed.service
  2. Back up both directories:   save root-only copies of "$legacy_dir" and /var/lib/irlume
  3. Inspect and diff:           compare files, symlinks, and types between "$legacy_dir" and /var/lib/irlume
  4. Reconcile authoritative state into root-owned 0700 /var/lib/irlume
  5. Verify ownership/mode:      sudo chown -R root:root /var/lib/irlume && sudo chmod 0700 /var/lib/irlume
  6. Re-run scripts/install-host.sh --ort <path-to-libonnxruntime.so.X.Y.Z>
EOF
    exit 1
}

if [[ -n "$existing_state_dir" && "$existing_state_dir" != "/var/lib/irlume" ]]; then
    if [[ -e "$existing_state_dir" || -L "$existing_state_dir" ]]; then
        if [[ -L "$existing_state_dir" || ! -d "$existing_state_dir" || ! -r "$existing_state_dir" || ! -x "$existing_state_dir" ]]; then
            echo "refusing to switch IRLUME_STATE_DIR: legacy state path $existing_state_dir is not a readable directory" >&2
            exit 1
        fi
        if [[ -L /var/lib/irlume || ( -e /var/lib/irlume && ! -d /var/lib/irlume ) ]]; then
            echo "refusing symlink or non-directory at /var/lib/irlume" >&2
            exit 1
        fi
        if [[ ! -d /var/lib/irlume || ! "$existing_state_dir" -ef /var/lib/irlume ]]; then
            legacy_list="$WORK_DIR/legacy-state-entries"
            if ! find "$existing_state_dir" -mindepth 1 -print0 > "$legacy_list"; then
                echo "refusing to switch IRLUME_STATE_DIR: failed to inspect legacy state directory $existing_state_dir" >&2
                exit 1
            fi
            if [[ -s "$legacy_list" ]]; then
                if [[ ! -d /var/lib/irlume ]]; then
                    print_migration_refusal "$existing_state_dir" "/var/lib/irlume does not exist"
                fi
                if [[ ! -r /var/lib/irlume || ! -x /var/lib/irlume ]]; then
                    echo "refusing to switch IRLUME_STATE_DIR: /var/lib/irlume is not readable" >&2
                    exit 1
                fi
                first_missing_reason=""
                first_conflict_reason=""
                while IFS= read -r -d '' entry; do
                    if [[ "$existing_state_dir" == "/" ]]; then
                        rel="${entry#/}"
                    else
                        rel="${entry#"$existing_state_dir"/}"
                    fi
                    dst="/var/lib/irlume/$rel"
                    if [[ -L "$entry" ]]; then
                        [[ -n "$first_conflict_reason" ]] || first_conflict_reason="unexpected symlink $rel in legacy state directory"
                    elif [[ -d "$entry" ]]; then
                        if [[ ! -e "$dst" && ! -L "$dst" ]]; then
                            [[ -n "$first_missing_reason" ]] || first_missing_reason="directory $rel not migrated to /var/lib/irlume"
                        elif [[ -L "$dst" || ! -d "$dst" ]]; then
                            [[ -n "$first_conflict_reason" ]] || first_conflict_reason="directory $rel conflicts with non-directory /var/lib/irlume/$rel"
                        elif [[ ! -r "$dst" || ! -x "$dst" ]]; then
                            [[ -n "$first_conflict_reason" ]] || first_conflict_reason="directory /var/lib/irlume/$rel is not readable"
                        fi
                    elif [[ -f "$entry" ]]; then
                        if [[ ! -r "$entry" ]]; then
                            echo "refusing to switch IRLUME_STATE_DIR: unreadable legacy state file $entry" >&2
                            exit 1
                        fi
                        if [[ ! -e "$dst" && ! -L "$dst" ]]; then
                            [[ -n "$first_missing_reason" ]] || first_missing_reason="state file $rel not migrated to /var/lib/irlume"
                        elif [[ -L "$dst" || ! -f "$dst" ]]; then
                            [[ -n "$first_conflict_reason" ]] || first_conflict_reason="state file $rel conflicts with non-regular /var/lib/irlume/$rel"
                        elif [[ ! -r "$dst" ]]; then
                            [[ -n "$first_conflict_reason" ]] || first_conflict_reason="state file /var/lib/irlume/$rel is not readable"
                        elif ! cmp -s "$entry" "$dst"; then
                            [[ -n "$first_conflict_reason" ]] || first_conflict_reason="state file $rel differs from /var/lib/irlume/$rel"
                        fi
                    else
                        [[ -n "$first_conflict_reason" ]] || first_conflict_reason="non-regular entry $rel in legacy state directory"
                    fi
                done < "$legacy_list"
                if [[ -n "$first_conflict_reason" ]]; then
                    print_conflict_refusal "$existing_state_dir" "$first_conflict_reason"
                elif [[ -n "$first_missing_reason" ]]; then
                    print_migration_refusal "$existing_state_dir" "$first_missing_reason"
                fi
            fi
        fi
    fi
fi

if [[ -n "$dropin_state_dir" && "$dropin_state_dir" != "/var/lib/irlume" ]]; then
    cat >&2 <<EOF
refusing to switch IRLUME_STATE_DIR: systemd drop-in
  $DROPIN_EFFECTIVE_SOURCE
overrides IRLUME_STATE_DIR to $dropin_state_dir, so systemd would re-apply that
override over the new /etc/systemd/system/irlumed.service on restart.

Remove or update that drop-in before re-running scripts/install-host.sh.
EOF
    exit 1
fi

# Validate all privileged destination ancestor directories before writing any
# binaries, libraries, models, desktop files, or units.
verify_trusted_dir_chain /usr/local/bin
verify_trusted_dir_chain /usr/local/share/irlume/onnxruntime
verify_trusted_dir_chain /usr/local/share/irlume/models
verify_trusted_dir_chain /usr/local/share/applications
verify_trusted_dir_chain /usr/local/share/icons/hicolor/scalable/apps
verify_trusted_dir_chain /usr/libexec
verify_trusted_dir_chain /var/lib/irlume
verify_trusted_dir_chain /etc/udev/rules.d
UDEV_RULE_SRC="$REPO/packaging/udev/72-irlume-ir-nodes.rules"
if [[ -L "$UDEV_RULE_SRC" || ! -f "$UDEV_RULE_SRC" ]]; then
    echo "refusing non-regular udev rule: $UDEV_RULE_SRC" >&2
    exit 1
fi

PREFLIGHT_PAM_MODULE_DIR=""
for dir in /usr/lib64/security /usr/lib/security /usr/lib/x86_64-linux-gnu/security /lib/x86_64-linux-gnu/security; do
    if [[ -f "$dir/pam_permit.so" ]]; then PREFLIGHT_PAM_MODULE_DIR="$dir"; break; fi
done
[[ -n "$PREFLIGHT_PAM_MODULE_DIR" ]] || { echo 'cannot locate the Linux-PAM module directory' >&2; exit 1; }
verify_trusted_lib_dir_chain "$PREFLIGHT_PAM_MODULE_DIR" "$PREFLIGHT_PAM_MODULE_DIR/pam_irlume.so"

# Stage a regular file via a temp file inside the destination directory and
# atomic rename so reinstalling with an in-place or hardlinked source (e.g.
# --ort /usr/local/share/irlume/onnxruntime/libonnxruntime.so) never unlinks
# its own input before copying.
stage_regular_file() {
    local src="$1" dst="$2" mode="${3:-0644}" dst_dir tmp
    if [[ ! -L "$dst" && -d "$dst" ]]; then
        echo "refusing unexpected directory at $dst" >&2
        exit 1
    fi
    dst_dir="$(dirname "$dst")"
    verify_single_trusted_dir "$dst_dir" "$dst"
    tmp="$(mktemp "$dst_dir/.irlume-stage.XXXXXX")"
    TEMP_FILES+=("$tmp")
    cp -- "$src" "$tmp"
    chmod "$mode" "$tmp"
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        chown root:root "$tmp"
    fi
    mv -fT -- "$tmp" "$dst"
    unset 'TEMP_FILES[${#TEMP_FILES[@]}-1]'
}

# Stage ONNX Runtime and model weights into root-owned 0755/0644 storage under
# /usr/local/share/irlume so the root daemon never loads from a user-writable
# checkout or build directory.
for dest_dir in /usr/local/share/irlume /usr/local/share/irlume/onnxruntime /usr/local/share/irlume/models; do
    ensure_trusted_dir "$dest_dir" 0755
done

INSTALLED_ORT="/usr/local/share/irlume/onnxruntime/libonnxruntime.so"
stage_regular_file "$ORT" "$INSTALLED_ORT" 0644
if [[ -f "$ORT_COMPANION" ]]; then
    dest_companion="/usr/local/share/irlume/onnxruntime/libonnxruntime_providers_shared.so"
    stage_regular_file "$ORT_COMPANION" "$dest_companion" 0644
fi

INSTALL_MODELS=("${MODELS[@]}")
if [[ "$MESH_NAME" == "face_landmarks_detector.tflite" ]]; then
    INSTALL_MODELS+=("$MESH_NAME")
fi
for m in "${INSTALL_MODELS[@]}"; do
    stage_regular_file "$REPO/models/$m" "/usr/local/share/irlume/models/$m" 0644
done
INSTALLED_MESH="/usr/local/share/irlume/models/$MESH_NAME"

# Private machine state: root-owned 0700 /var/lib/irlume plus tmpfiles.d rules.
ensure_trusted_dir /var/lib/irlume 0700
chmod 0700 /var/lib/irlume
if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    chown root:root /var/lib/irlume
fi
install -Dm0644 "$REPO/packaging/tmpfiles.d/irlume.conf" /etc/tmpfiles.d/irlume.conf
if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /etc/tmpfiles.d/irlume.conf || true
fi

install -Dm0644 "$REPO/packaging/polkit/org.irlume.enroll.policy" \
  /usr/share/polkit-1/actions/org.irlume.enroll.policy
install -Dm0644 "$REPO/packaging/polkit/org.irlume.recovery-manage.policy" \
  /usr/share/polkit-1/actions/org.irlume.recovery-manage.policy
printf "%s\n" "Enrollment and recovery management require polkit and a desktop or registered terminal authentication agent."
ensure_trusted_dir /usr/local/bin 0755
stage_regular_file "$CARGO_RELEASE_DIR/irlumed" /usr/local/bin/irlumed 0755
stage_regular_file "$CARGO_RELEASE_DIR/irlume" /usr/local/bin/irlume 0755
# Stage the rewritten launcher inside private $WORK_DIR before installing so
# sed never edits in place under /usr/local/share/applications. Bind this local
# menu entry to the binary placed above, even when another package is installed.
# The desktop supplies the terminal and user identity.
staged_desktop="$WORK_DIR/io.github.archledger.Irlume.desktop"
sed \
    -e 's|^Exec=irlume tui$|Exec=/usr/local/bin/irlume tui|' \
    -e 's|^TryExec=irlume$|TryExec=/usr/local/bin/irlume|' \
    "$REPO/packaging/desktop/io.github.archledger.Irlume.desktop" > "$staged_desktop"
grep -Fqx 'Exec=/usr/local/bin/irlume tui' "$staged_desktop" \
    || { echo "failed to bind Exec in staged desktop entry" >&2; exit 1; }
grep -Fqx 'TryExec=/usr/local/bin/irlume' "$staged_desktop" \
    || { echo "failed to bind TryExec in staged desktop entry" >&2; exit 1; }
ensure_trusted_dir /usr/local/share/applications 0755
ensure_trusted_dir /usr/local/share/icons/hicolor/scalable/apps 0755
stage_regular_file "$staged_desktop" /usr/local/share/applications/io.github.archledger.Irlume.desktop 0644
stage_regular_file "$REPO/packaging/desktop/io.github.archledger.Irlume.svg" /usr/local/share/icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg 0644

ensure_trusted_dir /usr/libexec 0755
stage_regular_file "$CARGO_RELEASE_DIR/irlume-password-verify" /usr/libexec/irlume-password-verify 0755
# Preserve administrator-owned recovery policy on subsequent development installs.
if [[ ! -e /etc/pam.d/irlume-retry-reset ]]; then
    install -Dm0644 "$REPO/packaging/pam/irlume-retry-reset" /etc/pam.d/irlume-retry-reset
fi

# Shipped per-camera profiles (ADR-0023): 0755 directory plus any regular
# cameras.d/*.toml files at 0644 (never README.md).
for profile in "$REPO"/cameras.d/*.toml; do
    [[ -e "$profile" || -L "$profile" ]] || continue
    if [[ -L "$profile" || ! -f "$profile" ]]; then
        echo "refusing non-regular cameras.d profile: $profile" >&2
        exit 1
    fi
done
if [[ -L /usr/share/irlume || ( -e /usr/share/irlume && ! -d /usr/share/irlume ) ]]; then
    echo "refusing symlink or non-directory at /usr/share/irlume" >&2
    exit 1
fi
if [[ -L /usr/share/irlume/cameras.d || ( -e /usr/share/irlume/cameras.d && ! -d /usr/share/irlume/cameras.d ) ]]; then
    echo "refusing symlink or non-directory at /usr/share/irlume/cameras.d" >&2
    exit 1
fi
install -d -m0755 /usr/share/irlume/cameras.d
chmod 0755 /usr/share/irlume/cameras.d
if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    chown root:root /usr/share/irlume/cameras.d
fi
for existing in /usr/share/irlume/cameras.d/*.toml; do
    [[ -e "$existing" || -L "$existing" ]] || continue
    if [[ ! -L "$existing" && -d "$existing" ]]; then
        echo "refusing unexpected directory in /usr/share/irlume/cameras.d: $existing" >&2
        exit 1
    fi
    rm -f "$existing"
done
for profile in "$REPO"/cameras.d/*.toml; do
    [[ -e "$profile" || -L "$profile" ]] || continue
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        install -m0644 -o root -g root "$profile" /usr/share/irlume/cameras.d/
    else
        install -m0644 "$profile" /usr/share/irlume/cameras.d/
    fi
done

# Udev IR-node hardening rule (NO_RECORDS_YUYV_IR, ADR-0031 section 4):
# removes seat-user uaccess on descriptor-attested YUYV IR nodes without
# illumination records so non-root apps cannot interfere with the emitter
# during a burst. Reload rules only; never run `udevadm trigger` (existing open
# descriptors keep permissions, and application happens on next plug or boot).
ensure_trusted_dir /etc/udev/rules.d 0755
stage_regular_file "$UDEV_RULE_SRC" /etc/udev/rules.d/72-irlume-ir-nodes.rules 0644
if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules || true
fi

# Load the /usr/local/bin/irlumed AppArmor profile before (re)starting the
# daemon when AppArmor is active on this host.
if [[ -r /sys/module/apparmor/parameters/enabled ]] \
   && [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)" == "Y" ]] \
   && command -v apparmor_parser >/dev/null 2>&1; then
    install -Dm0644 "$REPO/packaging/apparmor/usr.local.bin.irlumed" /etc/apparmor.d/usr.local.bin.irlumed
    if ! apparmor_parser -r /etc/apparmor.d/usr.local.bin.irlumed; then
        echo "irlume: WARNING: the AppArmor profile did not load; irlumed may run unconfined." >&2
    fi
fi

# Derive the source-installed daemon unit from packaging/systemd/irlumed.service
# so it inherits every systemd hardening directive while binding ExecStart,
# ORT_DYLIB_PATH, IRLUME_STATE_DIR and model paths to root-owned local paths.
staged_unit="$WORK_DIR/irlumed.service"
sed \
    -e 's|^ExecStart=/usr/bin/irlumed$|ExecStart=/usr/local/bin/irlumed\nEnvironment="ORT_DYLIB_PATH=/usr/local/share/irlume/onnxruntime/libonnxruntime.so"\nEnvironment="IRLUME_STATE_DIR=/var/lib/irlume"|' \
    -e "s|^Environment=\"IRLUME_MESH_MODEL=/usr/share/irlume/models/.*\"$|Environment=\"IRLUME_MESH_MODEL=$INSTALLED_MESH\"|" \
    -e 's|=/usr/share/irlume/models/|=/usr/local/share/irlume/models/|g' \
    "$REPO/packaging/systemd/irlumed.service" > "$staged_unit"
grep -Fqx 'ExecStart=/usr/local/bin/irlumed' "$staged_unit" \
    || { echo "failed to bind ExecStart in generated irlumed.service" >&2; exit 1; }
grep -Fqx "Environment=\"ORT_DYLIB_PATH=$INSTALLED_ORT\"" "$staged_unit" \
    || { echo "failed to bind ORT_DYLIB_PATH in generated irlumed.service" >&2; exit 1; }
grep -Fqx 'Environment="IRLUME_STATE_DIR=/var/lib/irlume"' "$staged_unit" \
    || { echo "failed to bind IRLUME_STATE_DIR in generated irlumed.service" >&2; exit 1; }
grep -Fqx "Environment=\"IRLUME_MESH_MODEL=$INSTALLED_MESH\"" "$staged_unit" \
    || { echo "failed to bind IRLUME_MESH_MODEL in generated irlumed.service" >&2; exit 1; }
if grep -qE '(^ExecStart=/usr/bin/irlumed$|=/usr/share/irlume/models/)' "$staged_unit"; then
    echo "generated irlumed.service still references packaged /usr paths" >&2
    exit 1
fi
install -Dm0644 "$staged_unit" /etc/systemd/system/irlumed.service
install -Dm0644 "$REPO/packaging/systemd/irlumed.socket" /etc/systemd/system/irlumed.socket

# The private PAM view is prepared before LightDM, independently of irlumed.
# Bind every helper command to this source installation's binary.
# Reuse the preflight-verified PAM module directory; keep the fallback probe so
# standalone extraction tests (scripts/test-lightdm-packaging.py) stay self-contained.
PAM_MODULE_DIR="${PREFLIGHT_PAM_MODULE_DIR:-}"
if [[ -z "$PAM_MODULE_DIR" ]]; then
    for dir in /usr/lib64/security /usr/lib/security /usr/lib/x86_64-linux-gnu/security /lib/x86_64-linux-gnu/security; do
        if [[ -f "$dir/pam_permit.so" ]]; then PAM_MODULE_DIR="$dir"; break; fi
    done
    [[ -n "$PAM_MODULE_DIR" ]] || { echo 'cannot locate the Linux-PAM module directory' >&2; exit 1; }
fi
for pam_pair in "libpam_irlume.so:pam_irlume.so" "libpam_irlume_view.so:pam_irlume_view.so"; do
    pam_src="$CARGO_RELEASE_DIR/${pam_pair%%:*}"
    pam_dst="$PAM_MODULE_DIR/${pam_pair#*:}"
    if [[ ! -L "$pam_dst" && -d "$pam_dst" ]]; then
        echo "refusing unexpected directory at $pam_dst" >&2
        exit 1
    fi
    pam_tmp="$(mktemp "$PAM_MODULE_DIR/.irlume-pam.XXXXXX")"
    if ! cp -- "$pam_src" "$pam_tmp" || ! chmod 0644 "$pam_tmp" \
       || ! chown root:root "$pam_tmp" || ! mv -fT -- "$pam_tmp" "$pam_dst"; then
        rm -f -- "$pam_tmp"
        exit 1
    fi
done
for unit in irlume-lightdm-prepare.service irlume-lightdm-refresh.service irlume-lightdm-refresh.path irlume-lightdm-refresh.timer; do
    sed 's|/usr/bin/irlume |/usr/local/bin/irlume |g' "$REPO/packaging/systemd/$unit" > "$WORK_DIR/$unit"
    install -Dm0644 "$WORK_DIR/$unit" "/etc/systemd/system/$unit"
done
sed 's|/usr/bin/irlume |/usr/local/bin/irlume |g' "$REPO/packaging/lightdm/50-irlume-pam.conf" > "$WORK_DIR/50-irlume-pam.conf"
install -Dm0644 "$WORK_DIR/50-irlume-pam.conf" /etc/systemd/system/lightdm.service.d/50-irlume-pam.conf

systemctl daemon-reload
if systemctl is-active --quiet irlumed.service; then
    systemctl enable irlumed.socket irlumed.service
    systemctl restart irlumed.service
else
    systemctl enable --now irlumed.socket irlumed.service
fi
expected_exe="$(readlink -f /usr/local/bin/irlumed)"
verify_max_polls=50
verify_poll=0
last_verify_err=""
while :; do
    unit_state="$(systemctl is-active irlumed.service 2>/dev/null || true)"
    case "$unit_state" in
        active|activating|reloading) ;;
        *)
            echo "irlumed.service stopped while verifying MainPID (state: ${unit_state:-unknown})" >&2
            exit 1
            ;;
    esac
    if ! main_pid="$(systemctl show -p MainPID --value irlumed.service)"; then
        echo "failed to query irlumed.service MainPID via systemctl show" >&2
        exit 1
    fi
    if [[ "$main_pid" == "0" ]]; then
        last_verify_err="irlumed.service reported MainPID=0 after startup (state: $unit_state)"
    elif [[ ! "$main_pid" =~ ^[1-9][0-9]*$ ]]; then
        echo "systemctl show returned invalid MainPID for irlumed.service: '${main_pid}'" >&2
        exit 1
    elif running_exe="$(readlink "/proc/$main_pid/exe" 2>/dev/null)"; then
        if [[ "$running_exe" == "$expected_exe" ]]; then
            if [[ "$unit_state" == "active" ]]; then
                break
            fi
            last_verify_err="irlumed.service did not reach active state (state: $unit_state)"
        else
            case "$running_exe" in
                */systemd-executor|*/systemd-executor" (deleted)"|*/systemd|*/systemd" (deleted)")
                    last_verify_err="irlumed MainPID $main_pid is still running $running_exe, expected $expected_exe"
                    ;;
                *)
                    echo "irlumed MainPID $main_pid is running $running_exe, expected $expected_exe" >&2
                    exit 1
                    ;;
            esac
        fi
    else
        last_verify_err="failed to inspect /proc/$main_pid/exe for irlumed MainPID $main_pid"
    fi
    verify_poll=$((verify_poll + 1))
    if (( verify_poll >= verify_max_polls )); then
        echo "$last_verify_err" >&2
        exit 1
    fi
    sleep 0.2
done
printf '%s\n' "$unit_state"
journalctl -u irlumed -n 6 --no-pager

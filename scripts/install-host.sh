#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Install the irlume daemon + CLI on this host from a built repo checkout.
# Cross-distro (Fedora/Arch/Debian-family): binaries + systemd unit only; PAM
# wiring is a separate, distro-specific step. Run as root from the repo root,
# passing the concrete versioned ONNX Runtime shared object (not a symlink):
#   sudo bash scripts/install-host.sh --ort /path/to/libonnxruntime.so.1.32.0
set -euo pipefail

ORT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ort)
            [[ $# -ge 2 ]] || { echo "missing value for --ort" >&2; exit 2; }
            ORT="$2"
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
for b in irlumed irlume irlume-password-verify libpam_irlume_view.so; do
    [[ ! -L "$REPO/target/release/$b" && -f "$REPO/target/release/$b" ]] || {
        echo "missing or non-regular $REPO/target/release/$b; build first" >&2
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
TFLITE_PROBE="$REPO/target/release/examples/tflite_runtime_probe"
[[ ! -L "$TFLITE_PROBE" && -f "$TFLITE_PROBE" && -x "$TFLITE_PROBE" ]] || {
    echo "missing $TFLITE_PROBE; build with: cargo build --release -p irlume-vision --example tflite_runtime_probe" >&2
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

# Refuse to silently strand enrollments or sealed keyring tokens if an existing
# unit points at a non-empty legacy IRLUME_STATE_DIR (such as ~/.local/share/irlume)
# while /var/lib/irlume does not yet hold migrated state.
existing_state_dir=""
if [[ -f /etc/systemd/system/irlumed.service && ! -L /etc/systemd/system/irlumed.service ]]; then
    existing_state_dir="$(
        sed -nE \
            -e 's/^[[:space:]]*Environment="IRLUME_STATE_DIR=([^"]+)"[[:space:]]*$/\1/p' \
            -e 's/^[[:space:]]*Environment=IRLUME_STATE_DIR=([^[:space:]]+)[[:space:]]*$/\1/p' \
            /etc/systemd/system/irlumed.service | tail -n 1
    )"
    existing_state_dir="${existing_state_dir%/}"
fi
if [[ -n "$existing_state_dir" && "$existing_state_dir" != "/var/lib/irlume" ]]; then
    if [[ -d "$existing_state_dir" ]] \
       && [[ -n "$(ls -A "$existing_state_dir" 2>/dev/null || true)" ]] \
       && { [[ ! -d /var/lib/irlume ]] || [[ -z "$(ls -A /var/lib/irlume 2>/dev/null || true)" ]]; }; then
        cat >&2 <<EOF
refusing to switch IRLUME_STATE_DIR from existing non-empty state directory
  $existing_state_dir
to /var/lib/irlume because existing enrollments or keyring tokens would be stranded.

Migrate state manually before re-running scripts/install-host.sh:
  1. Stop the daemon:            sudo systemctl stop irlumed.service
  2. Inspect for symlinks:       sudo find "$existing_state_dir" -type l
  3. Create /var/lib/irlume:     sudo install -d -m0700 -o root -g root /var/lib/irlume
  4. Copy regular state files:   sudo cp -a --no-dereference "$existing_state_dir"/. /var/lib/irlume/
  5. Verify ownership/mode:      sudo chown -R root:root /var/lib/irlume && sudo chmod 0700 /var/lib/irlume
  6. Re-run scripts/install-host.sh --ort <path-to-libonnxruntime.so.X.Y.Z>
EOF
        exit 1
    fi
fi

# Stage ONNX Runtime and model weights into root-owned 0755/0644 storage under
# /usr/local/share/irlume so the root daemon never loads from a user-writable
# checkout or build directory.
for dest_dir in /usr/local/share/irlume /usr/local/share/irlume/onnxruntime /usr/local/share/irlume/models; do
    if [[ -L "$dest_dir" || ( -e "$dest_dir" && ! -d "$dest_dir" ) ]]; then
        echo "refusing symlink or non-directory at $dest_dir" >&2
        exit 1
    fi
    install -d -m0755 "$dest_dir"
    chmod 0755 "$dest_dir"
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        chown root:root "$dest_dir"
    fi
done

INSTALLED_ORT="/usr/local/share/irlume/onnxruntime/libonnxruntime.so"
if [[ ! -L "$INSTALLED_ORT" && -d "$INSTALLED_ORT" ]]; then
    echo "refusing unexpected directory at $INSTALLED_ORT" >&2
    exit 1
fi
rm -f "$INSTALLED_ORT"
if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    install -m0644 -o root -g root "$ORT" "$INSTALLED_ORT"
else
    install -m0644 "$ORT" "$INSTALLED_ORT"
fi
if [[ -f "$ORT_COMPANION" ]]; then
    dest_companion="/usr/local/share/irlume/onnxruntime/libonnxruntime_providers_shared.so"
    if [[ ! -L "$dest_companion" && -d "$dest_companion" ]]; then
        echo "refusing unexpected directory at $dest_companion" >&2
        exit 1
    fi
    rm -f "$dest_companion"
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        install -m0644 -o root -g root "$ORT_COMPANION" "$dest_companion"
    else
        install -m0644 "$ORT_COMPANION" "$dest_companion"
    fi
fi

INSTALL_MODELS=("${MODELS[@]}")
if [[ "$MESH_NAME" == "face_landmarks_detector.tflite" ]]; then
    INSTALL_MODELS+=("$MESH_NAME")
fi
for m in "${INSTALL_MODELS[@]}"; do
    dest="/usr/local/share/irlume/models/$m"
    if [[ ! -L "$dest" && -d "$dest" ]]; then
        echo "refusing unexpected directory at $dest" >&2
        exit 1
    fi
    rm -f "$dest"
    if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
        install -m0644 -o root -g root "$REPO/models/$m" "$dest"
    else
        install -m0644 "$REPO/models/$m" "$dest"
    fi
done
INSTALLED_MESH="/usr/local/share/irlume/models/$MESH_NAME"

# Private machine state: root-owned 0700 /var/lib/irlume plus tmpfiles.d rules.
if [[ -L /var/lib/irlume || ( -e /var/lib/irlume && ! -d /var/lib/irlume ) ]]; then
    echo "refusing symlink or non-directory at /var/lib/irlume" >&2
    exit 1
fi
install -d -m0700 /var/lib/irlume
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
install -d -m0755 /usr/local/bin
install -m 0755 "$REPO/target/release/irlumed" "$REPO/target/release/irlume" /usr/local/bin/
install -Dm0644 "$REPO/packaging/desktop/io.github.archledger.Irlume.desktop" /usr/local/share/applications/io.github.archledger.Irlume.desktop
install -Dm0644 "$REPO/packaging/desktop/io.github.archledger.Irlume.svg" /usr/local/share/icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg
# Bind this local menu entry to the binary placed above, even when another
# package is installed. The desktop supplies the terminal and user identity.
sed -i \
    -e 's|^Exec=irlume tui$|Exec=/usr/local/bin/irlume tui|' \
    -e 's|^TryExec=irlume$|TryExec=/usr/local/bin/irlume|' \
    /usr/local/share/applications/io.github.archledger.Irlume.desktop

install -Dm0755 "$REPO/target/release/irlume-password-verify" /usr/libexec/irlume-password-verify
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
staged_unit="$(mktemp)"
trap 'rm -f "${staged_unit:-}"' EXIT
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
rm -f "$staged_unit"
staged_unit=""

# The private PAM view is prepared before LightDM, independently of irlumed.
# Bind every helper command to this source installation's binary.
# Locate the existing Linux-PAM module directory rather than a distro label.
PAM_MODULE_DIR=""
for dir in /usr/lib64/security /usr/lib/security /usr/lib/x86_64-linux-gnu/security /lib/x86_64-linux-gnu/security; do
    if [[ -f "$dir/pam_permit.so" ]]; then PAM_MODULE_DIR="$dir"; break; fi
done
[[ -n "$PAM_MODULE_DIR" ]] || { echo 'cannot locate the Linux-PAM module directory' >&2; exit 1; }
install -Dm0644 "$REPO/target/release/libpam_irlume_view.so" "$PAM_MODULE_DIR/pam_irlume_view.so"
for unit in irlume-lightdm-prepare.service irlume-lightdm-refresh.service irlume-lightdm-refresh.path irlume-lightdm-refresh.timer; do
    install -Dm0644 "$REPO/packaging/systemd/$unit" "/etc/systemd/system/$unit"
    sed -i 's|/usr/bin/irlume |/usr/local/bin/irlume |g' "/etc/systemd/system/$unit"
done
install -Dm0644 "$REPO/packaging/lightdm/50-irlume-pam.conf" /etc/systemd/system/lightdm.service.d/50-irlume-pam.conf
sed -i 's|/usr/bin/irlume |/usr/local/bin/irlume |g' /etc/systemd/system/lightdm.service.d/50-irlume-pam.conf

systemctl daemon-reload
if systemctl is-active --quiet irlumed.service; then
    systemctl enable irlumed.socket irlumed.service
    systemctl restart irlumed.service
else
    systemctl enable --now irlumed.socket irlumed.service
fi
systemctl is-active irlumed.service
main_pid="$(systemctl show -p MainPID --value irlumed.service 2>/dev/null || true)"
if [[ "$main_pid" =~ ^[1-9][0-9]*$ ]]; then
    running_exe="$(readlink "/proc/$main_pid/exe")" || {
        echo "failed to inspect /proc/$main_pid/exe for irlumed MainPID $main_pid" >&2
        exit 1
    }
    expected_exe="$(readlink -f /usr/local/bin/irlumed)"
    if [[ "$running_exe" != "$expected_exe" ]]; then
        echo "irlumed MainPID $main_pid is running $running_exe, expected $expected_exe" >&2
        exit 1
    fi
fi
journalctl -u irlumed -n 6 --no-pager

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Install the irlume daemon + CLI on this host from a built repo checkout.
# Cross-distro (Fedora/Arch/Debian-family): binaries + systemd unit only; PAM
# wiring is a separate, distro-specific step. Run as root from the repo root:
#   sudo bash scripts/install-host.sh --ort /path/to/libonnxruntime.so
set -euo pipefail

ORT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ort) ORT="$2"; shift 2 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done
[[ -n "$ORT" && -f "$ORT" ]] || { echo "need --ort <libonnxruntime.so> (found: '$ORT')" >&2; exit 2; }

REPO="$(cd "$(dirname "$0")/.." && pwd)"
for b in irlumed irlume irlume-password-verify libpam_irlume_view.so; do
    [[ -f "$REPO/target/release/$b" ]] || { echo "missing $REPO/target/release/$b; build first" >&2; exit 1; }
done
for m in face_detection_yunet_2023mar.onnx glintr100.onnx face_landmark.onnx blaze_face_short_range.onnx liveness_vit.onnx flir.onnx; do
    [[ -f "$REPO/models/$m" ]] || { echo "missing $REPO/models/$m" >&2; exit 1; }
done

# Mesh default: the production default is the native face_landmarks_detector
# .tflite (#315), which needs a TFLite C runtime on this host. Probe the same
# candidate paths the daemon's resolver uses, and probe them THROUGH that
# resolver (a truncated or wrong-architecture .so is still a regular file,
# so -f alone would write a unit whose daemon cannot start); without a
# loadable runtime, fall back to the ONNX conversion.
TFLITE_PROBE="$REPO/target/release/examples/tflite_runtime_probe"
[[ -x "$TFLITE_PROBE" ]] || {
    echo "missing $TFLITE_PROBE; build with: cargo build --release -p irlume-vision --example tflite_runtime_probe" >&2
    exit 1
}
MESH="$REPO/models/face_landmark.onnx"
for lib in /usr/share/irlume/tflite/libtensorflowlite_c.so \
           /usr/lib64/libtensorflowlite_c.so \
           /usr/lib/libtensorflowlite_c.so \
           /usr/lib/x86_64-linux-gnu/libtensorflowlite_c.so; do
    [[ -f "$lib" ]] || continue
    if "$TFLITE_PROBE" "$lib"; then
        MESH="$REPO/models/face_landmarks_detector.tflite"
        [[ -f "$MESH" ]] || { echo "missing $MESH (run scripts/fetch-models.sh)" >&2; exit 1; }
        break
    fi
    echo "TFLite runtime exists but is not loadable, skipping: $lib" >&2
done
if [[ "$MESH" == *.onnx ]]; then
    echo "no loadable TFLite runtime found; mesh stays on the ONNX conversion (production default is the .tflite, see scripts/build-tflite-runtime.sh)"
fi

# State lives under the invoking user's home (single-admin install for now).
STATE_HOME="$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)"

install -Dm0644 "$REPO/packaging/polkit/org.irlume.enroll.policy" \
  /usr/share/polkit-1/actions/org.irlume.enroll.policy
install -Dm0644 "$REPO/packaging/polkit/org.irlume.recovery-manage.policy" \
  /usr/share/polkit-1/actions/org.irlume.recovery-manage.policy
printf "%s\n" "Enrollment and recovery management require polkit and a desktop or registered terminal authentication agent."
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

cat > /etc/systemd/system/irlumed.service <<EOF
[Unit]
Description=irlume face authentication daemon
After=multi-user.target

[Service]
Type=simple
ExecStart=/usr/local/bin/irlumed
Environment="ORT_DYLIB_PATH=$ORT"
Environment="IRLUME_DET_MODEL=$REPO/models/face_detection_yunet_2023mar.onnx"
Environment="IRLUME_MODEL=$REPO/models/glintr100.onnx"
Environment="IRLUME_MESH_MODEL=$MESH"
Environment="IRLUME_BLAZE_MODEL=$REPO/models/blaze_face_short_range.onnx"
Environment="IRLUME_VIT_PAD_MODEL=$REPO/models/liveness_vit.onnx"
Environment="IRLUME_PAD_IR_MODEL=$REPO/models/flir.onnx"
Environment="IRLUME_SOCKET=/run/irlume.sock"
Environment="IRLUME_STATE_DIR=$STATE_HOME/.local/share/irlume"
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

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
systemctl enable --now irlumed
sleep 1
systemctl is-active irlumed
journalctl -u irlumed -n 6 --no-pager

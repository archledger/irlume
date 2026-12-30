# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# shellcheck shell=bash
# Sourced by .github/workflows/ci.yml and .github/workflows/coverage.yml.

# Ubuntu's packaged v4l2loopback (0.12.x) predates this runner
# kernel's V4L2 API and fails to load; build upstream at a pinned
# commit instead. videodev may be in the core or extra modules
# package, depending on the running kernel's packaging.
# PAM test prerequisites are installed in the initial dependency step,
# independently of whether virtual camera nodes already exist.
# video8/9 are fed by ffmpeg; video10 is a spare the camera streaming
# tests feed themselves.
# The self-hosted runner provisions video8/9/10 persistently
# (v4l2loopback-dkms + modules-load.d + a udev rule granting group
# video); build-from-source only on a runner without them.
if [ ! -e /dev/video8 ]; then
kernel="$(uname -r)"
sudo apt-get install -y --no-install-recommends "linux-headers-$kernel" ffmpeg
# A rolling image can have loadable modules whose old package name
# is no longer in APT. Require the actual capability, not -extra.
# Azure 7.0 supplies videodev in linux-modules, without -extra.
if ! sudo modprobe videodev; then
  sudo apt-get install -y --no-install-recommends "linux-modules-$kernel"
  if ! sudo modprobe videodev; then
    sudo apt-get install -y --no-install-recommends "linux-modules-extra-$kernel"
    sudo modprobe videodev
  fi
fi
git clone https://github.com/v4l2loopback/v4l2loopback /tmp/v4l2loopback
git -C /tmp/v4l2loopback checkout 0f9ee86760b7f2bea174b7e3e7a1d38845da0ab4 # v0.15.4
make -C /tmp/v4l2loopback -j"$(nproc)"
sudo insmod /tmp/v4l2loopback/v4l2loopback.ko devices=3 video_nr=8,9,10 exclusive_caps=0
# Let udev finish applying its default (root:video 0660) perms BEFORE
# our chmod, otherwise a late udev event overrides it and a test opens
# the node with EACCES ("permission denied"), an intermittent flake.
sudo udevadm settle
sudo chmod 666 /dev/video8 /dev/video9 /dev/video10
fi
nohup ffmpeg -loglevel error -re -f lavfi -i testsrc2=size=640x480:rate=30 -pix_fmt yuyv422 -f v4l2 /dev/video8 >/tmp/feeder-rgb.log 2>&1 &
nohup ffmpeg -loglevel error -re -f lavfi -i testsrc2=size=640x400:rate=30 -pix_fmt gray -f v4l2 /dev/video9 >/tmp/feeder-ir.log 2>&1 &
# Readiness gate, derived from the v4l2loopback source and measured
# on real hardware rather than assumed:
#
#  * /sys/.../videoN/state is the cheap, non-blocking truth:
#    "output" = no producer attached, "capture" = one is streaming.
#    Measured to flip 45ms after a feeder starts.
#  * A read only happens once state says capture, so the common
#    "not started yet" case never touches a blocking ioctl.
#  * timeout -k is mandatory, not decorative: an ffmpeg blocked in
#    DQBUF ignores SIGTERM (measured alive 8+ minutes under plain
#    `timeout`), because SIGTERM cannot reach a task in that ioctl.
#    Only the follow-up SIGKILL ends it.
#  * A read that times out AFTER state=capture means the producer
#    vanished mid-read: that is a hard failure, not something to
#    retry, so say so and stop.
#
# Do NOT "fix" a flaky feeder with the module's keep_format=1 or
# timeout=N options: both make a DEAD feeder look like a live one,
# which is the failure this gate exists to catch.
wait_for_frame() {
  local dev limit sys deadline rc
  dev="$1"; limit="${2:-30}"
  sys="/sys/devices/virtual/video4linux/${dev##*/}"
  deadline=$(( SECONDS + limit ))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if [ "$(cat "$sys/state" 2>/dev/null)" = capture ]; then
      timeout -k 1 5 ffmpeg -nostdin -loglevel error \
        -f v4l2 -i "$dev" -frames:v 1 -f null - >/dev/null 2>&1
      rc=$?
      [ "$rc" = 0 ] && return 0
      if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
        echo "::error::$dev: read blocked in DQBUF, producer vanished mid-read"
        return 1
      fi
    fi
    sleep 0.2
  done
  echo "::error::$dev: no frame in ${limit}s (state=$(cat "$sys/state" 2>/dev/null)," \
       "format=$(cat "$sys/format" 2>/dev/null), buffers=$(cat "$sys/buffers" 2>/dev/null))"
  return 1
}
sudo chmod 666 /dev/video8 /dev/video9 /dev/video10 2>/dev/null || true
for d in /dev/video8 /dev/video9; do
  if ! wait_for_frame "$d" 30; then
    # Every diagnostic channel this step used to discard.
    echo "--- feeder processes:"; ps -o pid,stat,wchan:20,cmd -C ffmpeg || true
    echo "--- rgb feeder log:"; tail -20 /tmp/feeder-rgb.log 2>/dev/null || true
    echo "--- ir feeder log:";  tail -20 /tmp/feeder-ir.log 2>/dev/null || true
    exit 1
  fi
done
ls -l /dev/video8 /dev/video9 /dev/video10

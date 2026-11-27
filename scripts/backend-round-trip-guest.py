# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Bounded device-free observations of actual Debian candidates."""

import ctypes as c
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import termios
import time
import traceback

MARKER = "IRLUME_TASK6 "
MEDIA = Path("/run/irlume-task6-media")
CONFIG = Path("/etc/irlume/inference-backend-v1.json")
SETTINGS = Path("/etc/irlume/settings.conf")
STATUS = Path("/run/irlume-backend-status-v1.sock")
RECEIPT = Path("/usr/share/irlume/backend-activation-v1.json")
STATE = Path("/var/lib/irlume")
BIN = "/usr/bin/irlume"
UNITS = ("irlumed.socket", "irlumed.service")
HYBRID = "Hybrid (ONNX Runtime and TFLite)"
APT = ("apt-get", "-o", "Dir::Etc::sourcelist=/run/irlume-task6.list",
       "-o", "Dir::Etc::sourceparts=-", "-o", "Acquire::Retries=0")
INSTALL = (*APT, "--yes", "--no-install-recommends", "--no-remove", "install")
STOCK_252_ERROR = ("Failed to get property Service on interface org.freedesktop.systemd1.Socket: "
                   "Unknown interface org.freedesktop.systemd1.Socket or property Service.\n")


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def run(*args, check=True, timeout=20, cwd=None, input_text=None):
    proc = subprocess.run(args, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                                     "DEBIAN_FRONTEND": "noninteractive"},
                          capture_output=True, text=True, timeout=timeout, cwd=cwd, input=input_text)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{Path(args[0]).name}: {proc.returncode}: {proc.stderr[-1000:]}")
    return proc


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def record(case, **detail):
    with open("/dev/ttyS0", "w", encoding="ascii") as serial:
        serial.write("\n" + MARKER + json.dumps({"case": case, **detail}, sort_keys=True) + "\n")
        serial.flush()
        deadline = time.monotonic() + 10
        pending = struct.pack("I", 0)
        while struct.unpack("I", fcntl.ioctl(serial, termios.TIOCOUTQ, pending))[0]:
            require(time.monotonic() < deadline, "serial not drained")
            time.sleep(0.02)


def isolated():
    return (os.geteuid() == 0 and os.getpid() != 1 and
            Path("/sys/class/dmi/id/product_serial").read_text().strip() == "irlume-litert-private-bookworm"
            and os.uname().nodename == "irlume-bookworm-typed"
            and run("systemd-detect-virt").stdout.strip() in ("qemu", "kvm")
            and Path("/proc/1/comm").read_text().strip() == "systemd")


def service(property_name, unit="irlumed.service"):
    return run("systemctl", "show", "-P", property_name, unit).stdout.strip()


def passive(nobody=False):
    argv = (BIN, "auth", "backend", "status")
    if nobody:
        argv = ("runuser", "-u", "nobody", "--", *argv)
    return run(*argv).stdout


def ready_for(backend):
    expected = f"Active: {backend} (engine ready, not authentication qualification)"
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if expected in passive().splitlines():
            require(expected in passive(nobody=True).splitlines(), "public passive status")
            pid = int(service("MainPID"))
            require(pid > 1 and Path(f"/proc/{pid}/attr/current").read_text().strip() ==
                    "irlumed (enforce)", "daemon not in packaged AppArmor enforce profile")
            require(Path(f"/proc/{pid}/exe").stat() == Path("/usr/bin/irlumed").stat(),
                    "service executable does not match installed image")
            return pid
        time.sleep(0.25)
    raise RuntimeError(f"passive readiness did not confirm {backend}: {passive().strip()}")


def cli(*args, check=True, reason=None):
    result = run(BIN, "auth", "backend", *args, check=False, timeout=45)
    record("backend-command", args=args, code=result.returncode,
           stdout=result.stdout[-1000:], stderr=result.stderr[-1000:])
    require((result.returncode == 0) == check, "backend command did not match expected status")
    if reason is not None:
        require(reason in result.stderr, "backend refusal did not reach the expected boundary")


def identity():
    os_release = Path("/usr/lib/os-release")
    require(not os_release.is_symlink() and os_release.is_file(), "canonical os-release is not regular")
    values = os_release.read_text().splitlines()
    require("ID=debian" in values and 'VERSION_ID="12"' in values, "only Debian 12 admitted")
    require(os.path.samefile("/etc/os-release", os_release), "os-release alias")
    version = run("dpkg-query", "-W", "-f=${Version}", "systemd").stdout
    require(version == "252.39-1~deb12u2", "not the captured Bookworm systemd package")
    prop = run("busctl", "--system", "--auto-start=no", "--timeout=3s", "--json=short",
               "get-property", "org.freedesktop.systemd1",
               "/org/freedesktop/systemd1/unit/irlumed_2esocket",
               "org.freedesktop.systemd1.Socket", "Service", check=False)
    require(prop.returncode == 1 and not prop.stdout and prop.stderr == STOCK_252_ERROR,
            f"unexpected v252 missing-property diagnostic: {prop.stderr!r}")
    record("bookworm-abi", systemd=version, kernel=os.uname().release, v252_stderr=prop.stderr,
           os_release_sha256=digest(os_release), mount_targets=run("findmnt", "-rn", "-o", "TARGET").stdout.splitlines())


def snapshot(directory):
    return {str(path): digest(path) for path in sorted(directory.rglob("*"))
            if path.is_file() and not path.is_symlink()}


def absent_profile():
    result = run("runuser", "-u", "irlume-vm-test", "--", BIN, "profiles", "list", "--json")
    data = json.loads(result.stdout)
    require(data.get("ok") is True and data["data"]["profiles"] == [], "missing profile not observed")


def lightdm_password(password):
    """Call the installed vendor PAM service for the synthetic VM account."""
    pam, libc = c.CDLL("libpam.so.0"), c.CDLL(None)

    class Message(c.Structure):
        _fields_ = [("style", c.c_int), ("message", c.c_char_p)]

    class Response(c.Structure):
        _fields_ = [("response", c.c_void_p), ("code", c.c_int)]

    conversation = c.CFUNCTYPE(c.c_int, c.c_int, c.POINTER(c.POINTER(Message)),
                               c.POINTER(c.POINTER(Response)), c.c_void_p)

    class Conv(c.Structure):
        _fields_ = [("conversation", conversation), ("data", c.c_void_p)]

    libc.calloc.argtypes, libc.calloc.restype = (c.c_size_t, c.c_size_t), c.c_void_p
    libc.strdup.argtypes, libc.strdup.restype = (c.c_char_p,), c.c_void_p
    libc.free.argtypes = (c.c_void_p,)
    pam.pam_start.argtypes = (c.c_char_p, c.c_char_p, c.POINTER(Conv), c.POINTER(c.c_void_p))
    for name in ("pam_authenticate", "pam_acct_mgmt", "pam_end"):
        getattr(pam, name).argtypes = (c.c_void_p, c.c_int)

    @conversation
    def answer(count, messages, out, _):
        # PAM owns the allocated replies on success, never on refusal.
        if not 0 < count <= 8 or any(messages[i].contents.style not in (1, 3, 4) for i in range(count)):
            return 19  # PAM_CONV_ERR
        raw = libc.calloc(count, c.sizeof(Response))
        if not raw:
            return 19
        replies = c.cast(raw, c.POINTER(Response))
        for i in range(count):
            if messages[i].contents.style == 1:  # PAM_PROMPT_ECHO_OFF
                replies[i].response = libc.strdup(password.encode())
                if not replies[i].response:
                    for j in range(i):
                        libc.free(replies[j].response)
                    libc.free(raw)
                    return 19
        out[0] = replies
        return 0

    handle = c.c_void_p()
    code = pam.pam_start(b"lightdm", b"irlume-vm-test", c.byref(Conv(answer, None)), c.byref(handle))
    require(code == 0, "LightDM PAM did not initialize")
    try:
        code = pam.pam_authenticate(handle, 0)
        if code == 0:
            code = pam.pam_acct_mgmt(handle, 0)
        return code
    finally:
        pam.pam_end(handle, code)


def sealed_runtime(pid):
    maps = Path(f"/proc/{pid}/maps").read_text()
    require("/memfd:irlume-litert-runtime (deleted)" in maps and "libonnxruntime.so" not in maps,
            "unexpected LiteRT runtime mapping")
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        if os.readlink(fd) == "/memfd:irlume-litert-runtime (deleted)":
            with fd.open("rb") as runtime:
                require(fcntl.fcntl(runtime, fcntl.F_GET_SEALS) & 0x0f == 0x0f, "runtime is not sealed")
                return
    raise RuntimeError("retained memfd not found")


def matrix():
    # Check the same boundaries as the pinned first-boot fixture before
    # mounting media or changing guest state. USB need not exist in sysfs.
    require(os.uname().machine == "x86_64" and os.uname().release == "6.1.0-56-amd64",
            "not the pinned guest kernel")
    require(socket.if_nameindex() == [(1, "lo")] and not Path("/dev/bus/usb").exists(),
            "guest has a network or USB device")
    require(not any(list(Path("/dev").glob(prefix + "*")) for prefix in ("video", "media", "tpm")),
            "guest has a camera or TPM")
    require(not any(" - 9p " in row or " - virtiofs " in row for row in
                    Path("/proc/self/mountinfo").read_text().splitlines()), "guest has a host share")
    require(not Path("/usr/bin/irlumed").exists() and not STATE.exists() and
            not Path("/usr/sbin/lightdm").exists(), "guest was not pristine")
    require(run("dpkg", "--print-architecture").stdout.strip() == "amd64", "not a Debian amd64 install")
    record("isolated-guest", kernel=os.uname().release, network="loopback-only",
           usb=False, camera=False, tpm=False, host_share=False)

    MEDIA.mkdir(mode=0o755)
    run("mount", "-o", "ro,nosuid,nodev,noexec", "/dev/disk/by-label/cidata", str(MEDIA))
    require("ro" in run("findmnt", "-nro", "OPTIONS", str(MEDIA)).stdout.strip().split(","),
            "candidate media is not read-only")
    run("sha256sum", "--quiet", "--strict", "-c", "MEDIA-SHA256SUMS", timeout=60, cwd=MEDIA)

    package = {key: str(MEDIA / f"{key}.deb") for key in ("standard", "capable", "addon")}
    record("candidates", sha256={key: digest(value) for key, value in package.items()})
    Path("/run/irlume-task6.list").write_text(f"deb [trusted=yes] file:{MEDIA} ./\n")
    run(*APT, "update", timeout=55)
    policy = Path("/usr/sbin/policy-rc.d")
    with policy.open("x") as script:
        script.write('#!/bin/sh\ncase "$1" in lightdm|lightdm.service|display-manager.service) exit 101;; esac\nexit 0\n')
    policy.chmod(0o755)
    run(*INSTALL, "lightdm=1.26.0-8+deb12u1", timeout=300)
    run(*INSTALL, package["standard"], timeout=175)
    require(not RECEIPT.exists() and not STATUS.exists() and not CONFIG.exists() and
            "Active: unconfirmed" in passive() and service("ActiveState") == "active",
            "standard first install is not Hybrid-only")
    pam = snapshot(Path("/etc/pam.d"))
    identity()
    mismatch = run(*APT, "--simulate", "install", package["addon"], check=False)
    require(mismatch.returncode != 0 and
            "irlume-backend-activation-v1-" in mismatch.stdout + mismatch.stderr,
            "same-version standard base satisfied the addon")
    record("same-version-standard-refused")
    run(*INSTALL, "--reinstall", package["capable"], timeout=175)
    ready_for(HYBRID)
    require(not CONFIG.exists() and snapshot(Path("/etc/pam.d")) == pam, "capable base rewired PAM")
    receipt = json.loads(RECEIPT.read_text())
    for key, path in {
        "daemon_sha256": "/usr/bin/irlumed", "service_sha256": "/usr/lib/systemd/system/irlumed.service",
        "socket_sha256": "/usr/lib/systemd/system/irlumed.socket",
        "ort_drop_in_sha256": "/usr/lib/systemd/system/irlumed.service.d/10-ort.conf",
    }.items():
        require(receipt[key] == digest(path), f"installed receipt mismatch: {key}")
    record("capable-hybrid-ready", receipt=receipt)
    cli("preflight", "litert", check=False, reason="LiteRT open payload directory")
    run(*INSTALL, package["addon"], timeout=150)
    require(not CONFIG.exists() and snapshot(Path("/etc/pam.d")) == pam, "addon changed selection or PAM")
    ready_for(HYBRID)
    cli("preflight", "litert")
    pad = Path("/usr/share/irlume/litert-v1/liveness_vit_float32.tflite")
    hidden = pad.with_suffix(".held")
    pad.rename(hidden)
    try:
        cli("preflight", "litert", check=False, reason=pad.name)
        require(not CONFIG.exists(), "failed PAD preflight selected a backend")
        ready_for(HYBRID)
        pad.touch(exist_ok=False)
        cli("preflight", "litert", check=False, reason="unexpected file length")
        require(not CONFIG.exists(), "invalid PAD asset selected a backend")
        ready_for(HYBRID)
    finally:
        hidden.rename(pad)

    run("useradd", "-M", "-s", "/usr/sbin/nologin", "irlume-vm-test")
    password = secrets.token_urlsafe(24)
    run("chpasswd", input_text=f"irlume-vm-test:{password}\n")
    absent_profile()
    retry = snapshot(STATE / "retry")
    policy_digest = digest(SETTINGS) if SETTINGS.is_file() else None
    run("systemctl", "stop", *UNITS)
    require("Active: unconfirmed" in passive() and all(service("ActiveState", u) == "inactive" for u in UNITS),
            "passive status started a stopped unit")
    require(lightdm_password(password) == 0 and lightdm_password(password + "wrong") != 0,
            "vendor LightDM PAM password control failed")
    record("stock-lightdm-password-with-daemon-stopped", irlume_pam_wired=False)
    cli("set", "litert", "--yes")
    require(all(service("ActiveState", u) == "inactive" for u in UNITS), "stopped units were started")
    pending = passive()
    require("Configured: LiteRT\n" in pending and "Active: unconfirmed" in pending,
            "saved-but-stopped selection was reported as active")
    record("saved-selection-restart-pending", configured="LiteRT", active=None)
    run("systemctl", "start", *UNITS)
    sealed_runtime(ready_for("LiteRT"))
    absent_profile()
    record("litert-engine-ready", visit=1, sealed_runtime=True, profile_present=False)
    cli("set", "hybrid", "--yes")
    ready_for(HYBRID)
    absent_profile()
    cli("set", "litert", "--yes")
    sealed_runtime(ready_for("LiteRT"))
    absent_profile()
    record("litert-engine-ready", visit=2, sealed_runtime=True, profile_present=False)
    cli("set", "hybrid", "--yes")
    ready_for(HYBRID)
    require(snapshot(STATE / "retry") == retry and snapshot(Path("/etc/pam.d")) == pam and
            (digest(SETTINGS) if SETTINGS.is_file() else None) == policy_digest,
            "PAM, consent configuration or retry state changed")
    run("/usr/libexec/irlume/check-legacy-downgrade")
    record("installed-legacy-downgrade-check", active="Hybrid")
    run("mount", "--bind", "/usr/share", "/usr/share")
    try:
        run("mount", "-o", "remount,bind,ro", "/usr/share")
        cli("preflight", "litert")
        record("second-layout", mount=run("findmnt", "-nro", "TARGET,OPTIONS", "/usr/share").stdout.strip())
    finally:
        run("umount", "/usr/share")
    record("device-free-controls-complete", enrollments=0, saved_profile_round_trip="not-run")


def check_profile_evidence(steps):
    require(len(steps) == 5, "expected five profile observations")
    a, empty, b, a_again, b_again = steps
    require(empty is None, "first LiteRT selection inherited a profile")
    require(b_again is not None, "missing LiteRT profile evidence")
    for value in (a, b, a_again, b_again):
        require(isinstance(value, tuple) and len(value) == 2 and
                isinstance(value[0], str) and value[0] and
                isinstance(value[1], str) and re.fullmatch("[a-f0-9]{64}", value[1]),
                "expected profile reference and stored digest")
    require(a == a_again and b == b_again and a != b, "wrong retained profile")


def profile_negative_control():
    try:
        check_profile_evidence([("Hybrid fixture", "0" * 64), None, ("LiteRT fixture", "1" * 64),
                                ("Hybrid fixture", "0" * 64), None])
    except RuntimeError as error:
        require(str(error) == "missing LiteRT profile evidence", "negative failed for the wrong reason")
        print("missing LiteRT profile evidence refused (fixture validator only; no routing claim)")
    else:
        raise RuntimeError("missing second LiteRT result was accepted")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        profile_negative_control()
    elif sys.argv[1:] == ["--filter"]:
        for line in sys.stdin:
            if line.startswith(MARKER):
                print(json.dumps(json.loads(line.removeprefix(MARKER)), sort_keys=True), flush=True)
    elif not sys.argv[1:] and isolated():
        try:
            matrix()
        except Exception as error:
            log = run("journalctl", "-u", "irlumed.service", "-n", "12", "--no-pager", check=False)
            audit = run("journalctl", "-k", "-n", "200", "--no-pager", check=False).stdout.splitlines()
            denials = [line for line in audit if 'apparmor="DENIED"' in line and 'profile="irlumed"' in line]
            where = [f"{frame.name}:{frame.lineno}" for frame in traceback.extract_tb(error.__traceback__)
                     if frame.filename == __file__]
            record("error", reason=str(error), where=where[-4:], daemon=log.stdout[-2000:],
                   apparmor=denials[-6:])
        finally:
            record("poweroff")
            run("systemctl", "poweroff", "--no-block")
    else:
        raise SystemExit("refusing execution outside the isolated Bookworm guest")

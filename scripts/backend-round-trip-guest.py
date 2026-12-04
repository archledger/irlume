# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Bounded device-free observations of actual Debian candidates."""

import ctypes as c
from datetime import datetime, timezone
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
SERIAL = "/dev/ttyS1"
MEDIA = Path("/run/irlume-task6-media")
CONFIG = Path("/etc/irlume/inference-backend-v1.json")
SETTINGS = Path("/etc/irlume/settings.conf")
STATUS = Path("/run/irlume-backend-status-v1.sock")
RECEIPT = Path("/usr/share/irlume/backend-activation-v1.json")
STATE = Path("/var/lib/irlume")
OPTIONAL = (Path("/usr/lib/irlume/litert-v1"), Path("/usr/share/irlume/litert-v1"))
ACCOUNT = "irlume-vm-test"
DAEMON = Path("/usr/bin/irlumed")
BIN = "/usr/bin/irlume"
UNITS = ("irlumed.socket", "irlumed.service")
HYBRID = "Hybrid (ONNX Runtime and TFLite)"
APT = ("apt-get", "-o", "Dir::Etc::sourcelist=/run/irlume-task6.list",
       "-o", "Dir::Etc::sourceparts=-", "-o", "Acquire::Retries=0")
INSTALL = (*APT, "--yes", "--no-install-recommends", "--no-remove", "install")
STOCK_252_ERROR = ("Failed to get property Service on interface org.freedesktop.systemd1.Socket: "
                   "Unknown interface org.freedesktop.systemd1.Socket or property Service.\n")
MATRIX_CASES = (
    "isolated-guest", "candidates", "standard-engine-ready", "bookworm-abi",
    "same-version-standard-refused", "capable-hybrid-ready", "lightdm-view-prepared",
    "preflight-missing-payload", "preflight-paired", "preflight-missing-pad",
    "preflight-invalid-pad",
    "lightdm-wiring", "lightdm-password-with-daemon-stopped", "profile-initial-hybrid",
    "select-litert-stopped", "saved-selection-restart-pending", "profile-first-litert-empty",
    "profile-saved-litert", "select-hybrid", "profile-return-hybrid", "select-litert",
    "profile-return-litert", "selected-litert-startup-refused", "recover-hybrid-without-pad",
    "hybrid-recovered", "retained-metadata-blocks-downgrade", "installed-legacy-downgrade-check",
    "preflight-second-layout", "second-layout", "device-free-controls-complete", "poweroff",
)
PROFILE_CASES = ("profile-initial-hybrid", "profile-first-litert-empty", "profile-saved-litert",
                 "profile-return-hybrid", "profile-return-litert")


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


def serial_without_controlling_tty(path, flags):
    return os.open(path, flags | os.O_NOCTTY | os.O_CLOEXEC)


def record(case, **detail):
    with open(SERIAL, "w", encoding="ascii", opener=serial_without_controlling_tty) as serial:
        serial.write("\n" + MARKER + json.dumps({
            "case": case, "utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), **detail,
        }, sort_keys=True) + "\n")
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


# MainPID, NRestarts and main-process start time of the daemon that last
# reported ready. The start time catches a reused PID that NRestarts misses.
READY = None


def daemon_identity():
    return {key: int(service(key)) for key in ("MainPID", "NRestarts", "ExecMainStartTimestampMonotonic")}


def require_same_daemon(case):
    now = daemon_identity()
    changed = [f"{key} {READY[key]} -> {now[key]}" for key in READY if now[key] != READY[key]]
    require(not changed, f"{case}: the daemon that reported ready changed ({', '.join(changed)})")


def confined_pid(case):
    require_same_daemon(case)
    pid = READY["MainPID"]
    require(pid > 1 and Path(f"/proc/{pid}/attr/current").read_text().strip() ==
            "irlumed (enforce)", "daemon not in packaged AppArmor enforce profile")
    require(os.path.samefile(f"/proc/{pid}/exe", DAEMON),
            "service executable does not match installed image")
    require_same_daemon(case)
    return pid


def standard_ready():
    # Ping returns Ok("starting") before engine_ready, and Pong afterwards.
    # Check the responding root process is the already-active systemd MainPID.
    global READY
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        require(service("ActiveState") == "active", "standard service is not active")
        before = daemon_identity()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(1)
                client.connect("/run/irlume.sock")
                pid, uid, _ = struct.unpack("3i", client.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
                # systemd bound this socket. Its SO_PEERCRED may name PID 1.
                require(uid == 0 and pid in (1, before["MainPID"]),
                        "standard readiness peer was not systemd or the packaged daemon")
                client.sendall(b'"Ping"\n')
                with client.makefile("rb") as stream:
                    reply = stream.readline(256)
                if reply == b'"Pong"\n':
                    READY = before
                    pid = confined_pid("standard readiness")
                    require("libonnxruntime.so" in Path(f"/proc/{pid}/maps").read_text(),
                            "standard daemon did not map ONNX Runtime")
                    listing = run("dpkg-query", "-S", str(DAEMON)).stdout
                    require(listing.strip() == "irlume: /usr/bin/irlumed", "standard image owner mismatch")
                    expected, = [line.split()[0] for line in
                                 Path("/var/lib/dpkg/info/irlume.md5sums").read_text().splitlines()
                                 if line.split()[-1] == "usr/bin/irlumed"]
                    with DAEMON.open("rb") as executable:
                        actual = hashlib.file_digest(executable, lambda: hashlib.md5(usedforsecurity=False))
                    require(actual.hexdigest() == expected, "standard installed image changed")
                    require_same_daemon("standard-engine-ready")
                    record("standard-engine-ready", apparmor="enforce", engine="Hybrid",
                           probe="Pong", daemon_sha256=digest(DAEMON))
                    return
                require(reply == b'{"Ok":"starting"}\n', "unexpected standard readiness reply")
        except (TimeoutError, ConnectionError):
            pass
        time.sleep(0.25)
    raise RuntimeError("standard engine never answered ready within the deadline")


def ready_for(backend):
    global READY
    expected = f"Active: {backend} (engine ready, not authentication qualification)"
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        # Read before the probes, so a restart after them cannot take the credit.
        before = daemon_identity()
        if before["MainPID"] > 1 and expected in passive().splitlines():
            require(expected in passive(nobody=True).splitlines(), "public passive status")
            READY = before
            return confined_pid(f"{backend} readiness")
        time.sleep(0.25)
    raise RuntimeError(f"passive readiness did not confirm {backend}: {passive().strip()}")


def cli(case, *args, check=True, reason=None):
    result = run(BIN, "auth", "backend", *args, check=False, timeout=45)
    record(case, args=args, code=result.returncode,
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


def profile_listing():
    result = run("runuser", "-u", ACCOUNT, "--", BIN, "profiles", "list", "--json")
    data = json.loads(result.stdout)
    require(data.get("ok") is True and data.get("command") == "profiles.list", "profile listing failed")
    return data["data"]["profiles"]


def metadata_path(backend):
    root = STATE if backend == "hybrid" else STATE / "litert-v1"
    return root / f"{ACCOUNT}.json"


def write_metadata(backend):
    require(all(service("ActiveState", unit) == "inactive" for unit in UNITS),
            "metadata writes require both Irlume units stopped")
    path = metadata_path(backend)
    info = path.parent.lstat()
    require(not path.parent.is_symlink() and path.parent.is_dir() and
            info.st_uid == 0 and not info.st_mode & 0o022, "unsafe fixture namespace")
    uid = int(run("id", "-u", ACCOUNT).stdout)
    require(uid >= 1000, "fixture is not an ordinary guest account")
    # Enrollment and FaceProfile's existing plaintext metadata shape. No key,
    # camera binding, calibration, scan, embedding or face authority.
    name = f"metadata-only-{backend}"
    payload = json.dumps({"user": ACCOUNT, "uid": uid,
                          "profiles": [{"name": name, "scans": []}]}).encode() + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(payload)
    return name, hashlib.sha256(payload).hexdigest()


def record_profile(case, backend, expected):
    listed = profile_listing()
    path = metadata_path(backend)
    if expected is None:
        require(not listed and not path.exists() and not path.is_symlink(),
                "first LiteRT listing or namespace was not empty")
        value = None
    else:
        require(len(listed) == 1 and listed[0]["display_name"] == expected[0] and
                listed[0]["scans"] == listed[0]["recognizers"] == [],
                "installed listing did not return the expected zero-scan metadata")
        value = (listed[0]["display_name"], digest(path))
        require(value == expected, "metadata file bytes changed")
    require_same_daemon(case)
    record(case, backend=backend, metadata=value)
    return value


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
    code = pam.pam_start(b"lightdm", ACCOUNT.encode(), c.byref(Conv(answer, None)), c.byref(handle))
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
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            # The daemon's reply thread closes its socket as this probe returns.
            continue
        if target == "/memfd:irlume-litert-runtime (deleted)":
            with fd.open("rb") as runtime:
                require(fcntl.fcntl(runtime, fcntl.F_GET_SEALS) & 0x0f == 0x0f, "runtime is not sealed")
                require_same_daemon("sealed LiteRT runtime")
                return
    raise RuntimeError("retained memfd not found")


def lightdm_wiring():
    # No force, direct edits, private-view fabrication, or dummy devices. A
    # successful command with face login 'off' does not wire face fallback.
    result = run(BIN, "login", "enable", "--apply", check=False, timeout=30)
    plan = [line.strip() for line in result.stdout.splitlines()
            if "plan " in line and "face login:" in line]
    sources = (Path("/etc/pam.d/lightdm"), Path("/run/irlume-lightdm/pam.d/lightdm"))
    wired = any(path.is_file() and any(
        line.strip().startswith("auth ") and re.search(r"\bpam_irlume\.so\b", line)
        for line in path.read_text().splitlines()) for path in sources)
    require(not wired, "unexpected LightDM face wiring; stock PAM control would be ambiguous")
    require(len(plan) == 1 and "face login: off" in plan[0],
            "product did not establish the device-free LightDM wiring limitation")
    record("lightdm-wiring", outcome="face-login-off", irlume_pam_wired=False,
           product_exit=result.returncode)


def selected_startup_failure(pad, hidden):
    run("systemctl", "stop", *UNITS)
    selector = digest(CONFIG)
    pad_hash = digest(pad)
    pad.rename(hidden)
    try:
        cursor = run("journalctl", "-n", "0", "--show-cursor").stdout.split("-- cursor: ")[-1].strip()
        require(re.fullmatch(r"[a-z]=[0-9a-f]+(?:;[a-z]=[0-9a-f]+)+", cursor),
                "no unambiguous fresh journal cursor")
        run("systemctl", "start", *UNITS, check=False)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            lines = run("journalctl", "--after-cursor", cursor, "-u", UNITS[1],
                        "--no-pager", "-o", "cat").stdout.splitlines()
            if any(line.startswith("irlumed: failed to load models: io: LiteRT " + pad.name + ":")
                   and "No such file or directory" in line for line in lines):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("selected daemon did not report the fresh missing PAD startup failure")
        # Before anything is stopped: the refusal must be the daemon's own exit,
        # not a state the stop below produces, and no engine may be reported ready.
        # The daemon writes that line before it exits, and systemd records the
        # exit a moment later: wait for the record, within a bound.
        deadline = time.monotonic() + 10
        while service("ExecMainStatus") != "1" or service("Result") != "exit-code":
            if time.monotonic() >= deadline:
                raise RuntimeError("selected daemon did not exit on the missing PAD startup failure")
            time.sleep(0.1)
        require("(engine ready" not in passive(),
                "selected daemon reported a ready engine without its PAD model")
        # Stock restart policy may be in auto-restart. Quiesce before
        # recovery; no unit overrides, fake selector or auth request.
        run("systemctl", "stop", *UNITS)
        status = passive().splitlines()
        require(digest(CONFIG) == selector and "Configured: LiteRT" in status and
                any(line.startswith("Active: unconfirmed") for line in status),
                "selected startup failure hid the selection or reported a ready engine")
        record("selected-litert-startup-refused", selected="LiteRT", active=None,
               reason="missing-rgb-pad", selector_preserved=True)
        cli("recover-hybrid-without-pad", "set", "hybrid", "--yes")
        require(not CONFIG.exists() and all(service("ActiveState", unit) == "inactive" for unit in UNITS),
                "offline Hybrid recovery did not preserve the stopped pair")
        run("systemctl", "start", *UNITS)
        ready_for(HYBRID)
        require(not pad.exists(), "Hybrid recovery unexpectedly required a LiteRT PAD file")
        require_same_daemon("hybrid-recovered")
        record("hybrid-recovered", active="Hybrid", litert_pad_present=False)
    finally:
        hidden.rename(pad)
        require(digest(pad) == pad_hash, "original PAD file did not survive the negative control")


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
    require(Path(SERIAL).is_char_device() and
            Path(SERIAL).name not in Path("/sys/class/tty/console/active").read_text().split(),
            "guest evidence serial must not be a kernel console")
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
    require(all(not path.exists() and not path.is_symlink()
                for path in (RECEIPT, STATUS, CONFIG, *OPTIONAL)) and
            "Active: unconfirmed" in passive(),
            "standard first install is not Hybrid-only")
    standard_ready()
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
    require_same_daemon("capable-hybrid-ready")
    record("capable-hybrid-ready", receipt=receipt)
    # LiteRT admission with LightDM checks its private PAM view, which LightDM
    # has not prepared: it was installed without starting. Prepare it the
    # documented way before the first preflight.
    prepared = run(BIN, "login", "lightdm-prestart", "lightdm.service", check=False, timeout=60)
    record("lightdm-view-prepared", code=prepared.returncode, stderr=prepared.stderr[-1000:])
    require(prepared.returncode == 0, "LightDM's private PAM view was not prepared")
    cli("preflight-missing-payload", "preflight", "litert", check=False,
        reason="LiteRT open payload directory")
    run(*INSTALL, package["addon"], timeout=150)
    require(not CONFIG.exists() and snapshot(Path("/etc/pam.d")) == pam, "addon changed selection or PAM")
    ready_for(HYBRID)
    cli("preflight-paired", "preflight", "litert")
    pad = Path("/usr/share/irlume/litert-v1/liveness_vit_float32.tflite")
    hidden = pad.with_suffix(".held")
    pad.rename(hidden)
    try:
        cli("preflight-missing-pad", "preflight", "litert", check=False, reason=pad.name)
        require(not CONFIG.exists(), "failed PAD preflight selected a backend")
        ready_for(HYBRID)
        pad.touch(exist_ok=False)
        cli("preflight-invalid-pad", "preflight", "litert", check=False, reason="unexpected file length")
        require(not CONFIG.exists(), "invalid PAD asset selected a backend")
        ready_for(HYBRID)
    finally:
        hidden.rename(pad)

    run("useradd", "-M", "-s", "/usr/sbin/nologin", ACCOUNT)
    password = secrets.token_urlsafe(24)
    require(run("chpasswd", input_text=f"{ACCOUNT}:{password}\n", check=False).returncode == 0,
            "could not set up the disposable PAM account")
    require(not profile_listing(), "new account unexpectedly has a profile")
    lightdm_wiring()
    require(snapshot(Path("/etc/pam.d")) == pam, "unwired LightDM check altered the vendor PAM stack")
    retry = snapshot(STATE / "retry")
    policy_digest = digest(SETTINGS) if SETTINGS.is_file() else None
    run("systemctl", "stop", *UNITS)
    require("Active: unconfirmed" in passive() and all(service("ActiveState", u) == "inactive" for u in UNITS),
            "passive status started a stopped unit")
    require(lightdm_password(password) == 0 and lightdm_password(password + "wrong") != 0,
            "vendor LightDM PAM password control failed")
    record("lightdm-password-with-daemon-stopped", irlume_pam_wired=False, stock_password_control=True)
    del password
    hybrid = write_metadata("hybrid")
    run("systemctl", "start", *UNITS)
    ready_for(HYBRID)
    first_hybrid = record_profile(PROFILE_CASES[0], "hybrid", hybrid)
    run("systemctl", "stop", *UNITS)
    cli("select-litert-stopped", "set", "litert", "--yes")
    require(all(service("ActiveState", u) == "inactive" for u in UNITS), "stopped units were started")
    pending = passive()
    require("Configured: LiteRT\n" in pending and "Active: unconfirmed" in pending,
            "saved-but-stopped selection was reported as active")
    record("saved-selection-restart-pending", configured="LiteRT", active=None)
    run("systemctl", "start", *UNITS)
    sealed_runtime(ready_for("LiteRT"))
    empty_litert = record_profile(PROFILE_CASES[1], "litert", None)
    run("systemctl", "stop", *UNITS)
    litert = write_metadata("litert")
    run("systemctl", "start", *UNITS)
    sealed_runtime(ready_for("LiteRT"))
    saved_litert = record_profile(PROFILE_CASES[2], "litert", litert)
    cli("select-hybrid", "set", "hybrid", "--yes")
    ready_for(HYBRID)
    returned_hybrid = record_profile(PROFILE_CASES[3], "hybrid", hybrid)
    cli("select-litert", "set", "litert", "--yes")
    sealed_runtime(ready_for("LiteRT"))
    returned_litert = record_profile(PROFILE_CASES[4], "litert", litert)
    check_profile_evidence([first_hybrid, empty_litert, saved_litert, returned_hybrid, returned_litert])
    selected_startup_failure(pad, hidden)
    require(snapshot(STATE / "retry") == retry and snapshot(Path("/etc/pam.d")) == pam and
            (digest(SETTINGS) if SETTINGS.is_file() else None) == policy_digest,
            "PAM, consent configuration or retry state changed")
    guard = "/usr/libexec/irlume/check-legacy-downgrade"
    refused = run(guard, check=False)
    require(refused.returncode == 1 and "Legacy downgrade refused" in refused.stderr,
            "installed downgrade guard accepted retained LiteRT metadata")
    record("retained-metadata-blocks-downgrade")
    run("systemctl", "stop", *UNITS)
    # Only the LiteRT fixture goes: the guard must accept a retained Hybrid
    # profile and leave its bytes alone.
    path = metadata_path("litert")
    require(not path.is_symlink() and digest(path) == litert[1], "fixture changed before cleanup")
    path.unlink()  # Remove only our verified guest test file, not from the package guard.
    run("systemctl", "start", *UNITS)
    ready_for(HYBRID)
    retained = metadata_path("hybrid")
    require(not retained.is_symlink() and digest(retained) == hybrid[1], "Hybrid fixture changed")
    run(guard)
    require(digest(retained) == hybrid[1], "downgrade guard changed the retained Hybrid profile")
    require_same_daemon("installed-legacy-downgrade-check")
    record("installed-legacy-downgrade-check", active="Hybrid", retained_hybrid_profile=True)
    retained.unlink()  # Remove only our verified guest test file, not from the package guard.
    run("mount", "--bind", "/usr/share", "/usr/share")
    try:
        run("mount", "-o", "remount,bind,ro", "/usr/share")
        cli("preflight-second-layout", "preflight", "litert")
        record("second-layout", mount=run("findmnt", "-nro", "TARGET,OPTIONS", "/usr/share").stdout.strip())
    finally:
        run("umount", "/usr/share")
    record("device-free-controls-complete", enrollments=0, metadata_writes=2,
           biometric_decisions=0, saved_profile_authentication="not-run")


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


def validate_case_order(records):
    errors = [r for r in records if r.get("case") == "error"]
    require(not errors, "guest reported an error; inspect the private serial evidence")
    require(tuple(r.get("case") for r in records) == MATRIX_CASES,
            "ordered guest observations are missing, duplicated or out of order")


def validate_matrix(serial, manifest):
    records = [json.loads(line) for line in serial.read_text().splitlines()]
    validate_case_order(records)
    evidence = {row["case"]: row for row in records}
    timestamps = [datetime.fromisoformat(row["utc"]) for row in records]
    require(all(stamp.utcoffset() == timezone.utc.utcoffset(None) for stamp in timestamps)
            and timestamps == sorted(timestamps), "invalid ordered UTC timestamps")
    require({key: value for key, value in evidence["isolated-guest"].items() if key not in ("case", "utc")}
            == dict(kernel="6.1.0-56-amd64", network="loopback-only", usb=False, camera=False,
                    tpm=False, host_share=False), "guest isolation evidence mismatch")
    hashes = {name.removesuffix(".deb"): sha for sha, name in
              (line.split() for line in manifest.read_text().splitlines())}
    require(evidence["candidates"]["sha256"] == hashes, "installed candidate inputs differ from the manifest")
    ready = evidence["standard-engine-ready"]
    require(ready["engine"] == "Hybrid" and ready["apparmor"] == "enforce" and
            ready["probe"] == "Pong" and re.fullmatch("[a-f0-9]{64}", ready["daemon_sha256"]),
            "standard engine readiness proof missing")
    abi = evidence["bookworm-abi"]
    require(abi["systemd"] == "252.39-1~deb12u2" and abi["v252_stderr"] == STOCK_252_ERROR,
            "Bookworm ABI evidence mismatch")
    require(all(evidence[case]["code"] == code for case, code in {
        "lightdm-view-prepared": 0, "preflight-missing-payload": 1, "preflight-paired": 0,
        "preflight-missing-pad": 1, "preflight-invalid-pad": 1, "select-litert-stopped": 0,
        "select-hybrid": 0, "select-litert": 0, "recover-hybrid-without-pad": 0,
        "preflight-second-layout": 0,
    }.items()), "wrong backend command result")
    require([evidence[case]["backend"] for case in PROFILE_CASES] ==
            ["hybrid", "litert", "litert", "hybrid", "litert"], "wrong metadata listing backend")
    check_profile_evidence([None if (value := evidence[case]["metadata"]) is None else tuple(value)
                            for case in PROFILE_CASES])
    failure, recovered = (evidence[case] for case in ("selected-litert-startup-refused", "hybrid-recovered"))
    require(failure["selected"] == "LiteRT" and failure["active"] is None and
            failure["selector_preserved"] is True and failure["reason"] == "missing-rgb-pad" and
            recovered["active"] == "Hybrid" and recovered["litert_pad_present"] is False,
            "selected-LiteRT failure and Hybrid recovery not established")
    require(evidence["lightdm-wiring"]["outcome"] == "face-login-off" and
            evidence["lightdm-wiring"]["irlume_pam_wired"] is False and
            evidence["lightdm-password-with-daemon-stopped"]["stock_password_control"] is True and
            evidence["lightdm-password-with-daemon-stopped"]["irlume_pam_wired"] is False,
            "PAM control is ambiguous")
    require(evidence["second-layout"]["mount"].startswith("/usr/share ro,"),
            "second layout did not prove a read-only /usr/share")
    summary = evidence["device-free-controls-complete"]
    require(summary["metadata_writes"] == 2 and summary["enrollments"] == 0 and
            summary["biometric_decisions"] == 0 and summary["saved_profile_authentication"] == "not-run",
            "invalid qualification scope")
    print(f"Verified {len(records)} ordered device-free observations; no enrollments or face decisions.")


def profile_negative_control():
    try:
        check_profile_evidence([("Hybrid fixture", "0" * 64), None, ("LiteRT fixture", "1" * 64),
                                ("Hybrid fixture", "0" * 64), None])
    except RuntimeError as error:
        require(str(error) == "missing LiteRT profile evidence", "negative failed for the wrong reason")
        print("missing LiteRT profile evidence refused (fixture validator only; no routing claim)")
    else:
        raise RuntimeError("missing second LiteRT result was accepted")


def restart_negative_control(field, new, what):
    # The daemon changed after both passive probes; only `field` shows it.
    state = {"MainPID": "4242", "NRestarts": "0", "ExecMainStartTimestampMonotonic": "1000"}
    old = state[field]

    def fake_passive(nobody=False):
        if nobody:
            state[field] = new
        return "Active: LiteRT (engine ready, not authentication qualification)\n"

    class FakeProc:
        def read_text(self):
            return "irlumed (enforce)\n"

    real = {"service": service, "passive": passive, "Path": Path, "READY": READY}
    samefile = os.path.samefile
    globals().update(service=lambda name, unit="irlumed.service": state[name], passive=fake_passive,
                     Path=lambda p: FakeProc() if str(p).startswith("/proc/4242/") else real["Path"](p))
    os.path.samefile = lambda a, b: True
    try:
        ready_for("LiteRT")
    except RuntimeError as error:
        require(str(error) == f"LiteRT readiness: the daemon that reported ready changed ({field} {old} -> {new})",
                f"{what} refused for the wrong reason: {error}")
        print(f"{what} after readiness refused (fixture only; no guest claim)")
    else:
        raise RuntimeError(f"{what} after readiness was credited to the ready daemon")
    finally:
        globals().update(real)
        os.path.samefile = samefile


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        profile_negative_control()
        restart_negative_control("NRestarts", "1", "daemon restart with a reused PID")
        restart_negative_control("ExecMainStartTimestampMonotonic", "2000",
                                 "daemon start outside the restart counter with a reused PID")
        restart_negative_control("MainPID", "4343", "daemon replacement")
    elif len(sys.argv) == 4 and sys.argv[1] == "--validate":
        validate_matrix(Path(sys.argv[2]), Path(sys.argv[3]))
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

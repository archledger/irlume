"""Bounded launcher and receipt verifier for the Book 2 discovery guest (B03) and its stream cases.

Evidence is a run from a full build: its manifest lists all four images. A development run
(--development) admits a build with fewer images, such as a kernel-only one, and a build marked
DEVELOPMENT-ONLY for its trace or audit alone; its receipt directory carries DEVELOPMENT-RUN and
its final line says it is not evidence. An incremental build is refused either way. Each
receipt's verified.txt names, after its nonce line, the SHA-256 of the files that judged it.
"""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "1379-lab-boot"))
import run_guest  # noqa: E402  (pinned QEMU path, version, scratch checks and serial parsing)
from run_guest import NON_PRINTABLE, read_serial, receipt_lines  # noqa: E402

PROTOCOL = "BOOK2_DISCOVERY_V1"
MAX_SERIAL = 8 * 1024 * 1024
TIMEOUT = 180
# One RGB launch may take the supervisor's 120 s wait for its result line and 30 s for its exit, beside boot.
RGB_TIMEOUT = 300
# Full-operation Stage C cases may run up to two RGB phases plus one IR burst, worker setup and teardown.
OP_TIMEOUT = 420
PREFIX = ("PID1", "DENY_ATTACHED", "PRE_INVENTORY_DENIED", "INTENT_RECORDED")
GRAPH_KINDS = ("media", "entity", "node", "link")
LAB = PREFIX + ("RESERVED",)
KNOWN = ("OWNER_RELEASED", "SECOND_BACKEND_STARTED", "IR_STUB_RAN")
BLOCKED = ("SECOND_BACKEND_BLOCKED unknown",)
REPLACED = "REPLACED same_devt=1 same_version=1 new_inode=1"
CLEAN = ("RELEASED_AFTER_REFUSAL", "SECOND_BACKEND_BLOCKED refused")
IPA_ROUTE = "IPA_ROUTE threaded {ipa}"
WORKER_EFFECTS = ("ctrl", "link", "link-failed", "fmt", "sel")
KERNEL_FAULT = re.compile(
    r"Kernel panic|\bOops\b|\bBUG:|\bWARNING:|\bKASAN\b|circular locking|INFO: possible|"
    r"INFO: trying to register|INFO: task .* blocked|general protection fault|Call Trace:")
# Nothing boots while a virtual machine of any account runs here. The kernel truncates
# process names to 15 characters, so the full command line is matched.
PGREP = "/usr/bin/pgrep"
PGREP_PATTERN = "(^|/)qemu-system-x86_64( |$)"
# "kernel" is a record no process wrote (interrupt context or a kernel thread); only stream cases have them.
EFFECT = re.compile(r"EFFECT ([0-9]+) ([0-9]+) (worker|supervisor|kernel|other) (\S.*)")
END = re.compile(r"EFFECTS_END ([0-9]+) dropped=([0-9]+)")
EVIDENCE_IMAGES = ("bzImage", "sim.cpio", "lab.cpio", "stock.cpio")
DEVELOPMENT_STAMP = "DEVELOPMENT-RUN"
# The files of this checkout that judge a receipt, a stream case's or a discovery case's, by their paths from
# this directory: the boot runner's serial helpers are among them, because both verifiers read the serial log
# through them. Their digests follow the receipt's nonce line, so a verdict names the rules it was judged by
# and a later re-verification under other rules is told apart.
JUDGES = ("verify_stream.py", "verify_op.py", "run_discovery.py", "contract/expected-stream.txt",
          "contract/expected-effects.txt", "contract/front.contract", "../1379-lab-boot/run_guest.py")
# Any list of files parses, so a receipt judged under another list says which files it names.
JUDGED_BY = re.compile(r"judged-by((?: [^\s=]+=[0-9a-f]{64})+)")


@dataclass(frozen=True)
class Case:
    image: str
    params: tuple[str, ...]
    events: tuple[str, ...]


@dataclass(frozen=True)
class RgbCase:
    launches: int
    faults: tuple[str, ...]
    outcomes: tuple[str, ...]
    front_port: str
    launcher_exit: int


# The stage B RGB cases, in the supervisor's order (kRgbCases), each with its launches, faults
# armed before the first launch, expected RGB_PHASE outcomes, front port state and launcher exit.
RGB_CASES = {
    "rgb-burst": RgbCase(1, (), ("released",), "standby", 0),
    "rgb-twice": RgbCase(2, (), ("released", "released"), "standby", 0),
    "rgb-env-scrubbed": RgbCase(1, (), ("released",), "standby", 0),
    "rgb-cfg-unlisted-link": RgbCase(1, (), ("hold partial-effects",), "off", 3),
    "rgb-cfg-imgu-fmt-refused": RgbCase(1, ("imgu-fw-no-binary",), ("refused-released",), "off", 3),
    "rgb-alloc-refused": RgbCase(1, (), ("hold partial-effects",), "off", 3),
    "rgb-start-input-refused": RgbCase(1, ("imgu-subdev-fmt-fail",), ("refused-released",), "off", 3),
    "rgb-start-teardown-refused": RgbCase(1, ("imgu-subdev-fmt-fail",), ("hold partial-effects",), "off", 3),
    "rgb-imgu-css-start-fail": RgbCase(1, ("imgu-fw-start-fail",), ("hold start-cleanup-unverified",), "standby", 3),
    "rgb-qbuf-sensor-start-fail": RgbCase(1, ("sensor-start-fail",), ("hold sensor-start-unconfirmed",), "standby", 0),
    "rgb-ctrl-unlisted": RgbCase(1, (), ("hold partial-effects",), "standby", 3),
    "rgb-imgu-stop-timeout": RgbCase(1, ("imgu-sp0-idle-timeout",), ("hold stop-unconfirmed",), "standby", 0),
    "rgb-front-halt-never": RgbCase(1, ("dma-halt-never",), ("hold stop-unconfirmed",), "standby", 0),
}
DEVELOPMENT_BUILD_LINES = ("development trace build (BOOK2_LAB_DEV_RECORD_ALL): not evidence",
                           "development audit build (BOOK2_LAB_DEV_SECCOMP_LOG): not evidence")
RGB_EFFECT = re.compile(r"EFFECT ([0-9]+) ([0-9]+) (supervisor|launcher|helper|kernel|other) (\S.*)")
# Standalone guest probes (outside the 63-case proof table).
PROBE_CASES = ("ro-media-link",)


@dataclass(frozen=True)
class Receipt:
    events: tuple[str, ...]
    effects: tuple[str, ...]
    topology: tuple[str, ...]


CASES = {
    "topology": Case("lab.cpio", (), PREFIX + ("TOPOLOGY_READ",)),
    "sim-controls": Case("lab.cpio", (), PREFIX + (
        "REPLACED same_devt=1 same_version=1 new_inode=1", "VERSION_BUMPED",
        "EXTRA_MEDIA_PRESENT", "SIM_CONTROLS_PASS")),
    "stock-baseline": Case("stock.cpio", (), PREFIX + (
        "IR_LINK_ENABLED", "WORKER_READY", "CAMERAS 2", "WORKER_EXITED 0", "STOCK_EFFECTS_OBSERVED")),
    "lab-front": Case("lab.cpio", (), LAB + (
        "WORKER_READY", "CAMERAS 1", IPA_ROUTE, "WORKER_EXITED 0", "GUARD admit") + KNOWN),
    "graph-ir-link-enabled": Case("lab.cpio", (), LAB + (
        "IR_LINK_ENABLED", "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0", "GUARD refuse link-state",
        "HOLD link-state") + BLOCKED),
    "graph-extra-entity": Case("lab.cpio", (), LAB + (
        "ENTITY_ADDED", "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0", "GUARD refuse version",
        "HOLD version") + BLOCKED),
    "hotplug-extra-media": Case("lab.cpio", (), LAB + (
        "MEDIA_ADDED", "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0", "GUARD refuse unreserved-open",
        "HOLD media-set") + BLOCKED),
    "sim-port-variant": Case("lab.cpio", ("book2_lab_sim.front_port=3",), PREFIX + (
        "REFUSED_CONTRACT_GRAPH", "REFUSED_BEFORE_RESERVATION", "SECOND_BACKEND_BLOCKED refused")),
    "effect-unlisted-link": Case("lab.cpio", (), LAB + (
        "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0",
        "GUARD refuse unlisted-effect link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1",
        "HOLD partial-effects") + BLOCKED),
    "replace-before-discovery": Case("lab.cpio", (), LAB + (
        REPLACED, "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0", "GUARD refuse identity",
        "HOLD replaced") + BLOCKED),
    "generation-during-discovery": Case("lab.cpio", (), LAB + (
        "BUMP_ARMED", "WORKER_READY", "CAMERAS 0", IPA_ROUTE, "WORKER_EXITED 0", "GUARD hold version",
        "HOLD version") + BLOCKED),
    "replace-after-discovery": Case("lab.cpio", (), LAB + (
        "WORKER_READY", "CAMERAS 1", IPA_ROUTE, "REPLACED_AFTER_DISCOVERY", "WORKER_EXITED 0", "GUARD admit",
        "HOLD replaced") + BLOCKED),
    "hotplug-during-discovery": Case("lab.cpio", (), LAB + (
        "MEDIA_ARMED", "WORKER_READY", "CAMERAS 0", IPA_ROUTE, "WORKER_EXITED 0", "GUARD hold extra-media",
        "HOLD media-set") + BLOCKED),
    "effect-unlisted-ctrl": Case("lab.cpio", (), LAB + (
        "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0",
        "GUARD refuse unlisted-effect ctrl ov5693_2-0036 0x9f0903=0", "HOLD partial-effects") + BLOCKED),
    "effect-unlisted-fmt": Case("lab.cpio", (), LAB + (
        "WORKER_READY", "CAMERAS 0", IPA_ROUTE, "WORKER_EXITED 0",
        "GUARD refuse unlisted-effect fmt ov5693_2-0036 0 0x0 2592x1944", "HOLD partial-effects") + BLOCKED),
    "ipa-replaced-before-factory": Case("lab.cpio", (), LAB + (
        "PAUSE_ARMED", "WORKER_READY", "MODULE_REPLACED_DURING_DISCOVERY", "CAMERAS 0", "IPA_NOT_MAPPED",
        "WORKER_EXITED 0", "GUARD refuse ipa-identity", "HOLD partial-effects") + BLOCKED),
    "replace-during-discovery": Case("lab.cpio", (), LAB + (
        "PAUSE_ARMED", "WORKER_READY", "REPLACED_DURING_DISCOVERY", "CAMERAS 0", IPA_ROUTE, "WORKER_EXITED 0",
        "GUARD hold snapshot", "HOLD replaced") + BLOCKED),
    "worker-cgroup-sibling": Case("lab.cpio", (), LAB + (
        "GRANTED_OPEN_OK ov5693_2-0036", "SIBLING_DENIED ov7251_4-0060", "SIBLING_DENIED ov8865_3-0010")),
    "ipa-bad-signature": Case("lab.cpio", (), LAB + (
        "SIGNATURE_CORRUPTED", "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0",
        "GUARD refuse ipa-signature") + CLEAN),
    "ipa-force-isolation": Case("lab.cpio", (), LAB + (
        "ISOLATION_CONFIGURED", "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0",
        "GUARD refuse configuration") + CLEAN),
    "ipa-env-override": Case("lab.cpio", (), LAB + (
        "ENV_OVERRIDE_SET", "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0",
        "GUARD refuse environment") + CLEAN),
    "ipa-identity-mismatch": Case("lab.cpio", (), LAB + (
        "MODULE_REPLACED", "WORKER_READY", "CAMERAS 0", "IPA_NOT_MAPPED", "WORKER_EXITED 0",
        "GUARD refuse ipa-identity") + CLEAN),
}


def _sections(path: Path) -> dict[str, tuple[str, ...]]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in path.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            if current in sections:
                raise ValueError(f"duplicate expectation section {current}")
            sections[current] = []
        elif current is None:
            raise ValueError("expectation record outside a section")
        else:
            sections[current].append(line)
    return {name: tuple(lines) for name, lines in sections.items()}


def expected_effects(case: str) -> tuple[str, ...]:
    sections = _sections(HERE / "contract" / "expected-effects.txt")
    if case not in sections:
        raise ValueError(f"no effect expectation for {case}")
    return sections[case]


def graph_records() -> tuple[str, ...]:
    lines = (HERE / "contract" / "front.contract").read_text().splitlines()
    return tuple(line for line in lines if line.split(" ", 1)[0] in GRAPH_KINDS)


def _split_releases(records):
    ordered = tuple(r for r in records if r.split(" ")[2:3] != ["release"])
    return ordered, Counter(r for r in records if r.split(" ")[2:3] == ["release"])


def check_outcome(events: tuple[str, ...], effects: tuple[str, ...]) -> None:
    """Outcome rules that hold for every case, independent of the case table."""
    worker_effects = [e for e in effects if e.split(" ")[1:3][0:1] == ["worker"] and e.split(" ")[2] in WORKER_EFFECTS]
    holds = [e for e in events if e.startswith("HOLD ")]
    if "RELEASED_AFTER_REFUSAL" in events and worker_effects:
        raise ValueError("release after refusal despite worker effects")
    if holds and ("SECOND_BACKEND_STARTED" in events or BLOCKED[0] not in events):
        raise ValueError("second backend not blocked after a hold")
    if "SECOND_BACKEND_STARTED" in events and "OWNER_RELEASED" not in events[:events.index("SECOND_BACKEND_STARTED")]:
        raise ValueError("second backend started without a known owner release")
    for e in events:
        if e.startswith("REPLACED ") and e != REPLACED:
            raise ValueError(f"replacement receipt does not prove same number and new inode: {e}")


def check_release_suffix(effects: tuple[str, ...]) -> None:
    """In the lab path the worker releases its nodes only after its last other record."""
    released = False
    for e in effects:
        _, who, kind = e.split(" ")[:3]
        if who != "worker":
            continue
        if kind == "release":
            released = True
        elif released:
            raise ValueError(f"worker record after a release: {e}")


def check_discovery(text: str, nonce: str, case: str, returncode: int,
                    ipa_digest: str = "0" * 64) -> Receipt:
    if case not in CASES:
        raise ValueError(f"unknown discovery case {case!r}")
    if returncode != 0:
        raise ValueError(f"guest failed ({returncode=})")
    if KERNEL_FAULT.search(text):
        raise ValueError("kernel fault or warning report in serial log")
    prefix = f"{PROTOCOL} {nonce} "
    events, effects, topology = [], [], []
    ended = False
    for line in receipt_lines(text):
        if not line.startswith("BOOK2_"):
            continue
        if NON_PRINTABLE.search(line):
            raise ValueError("control character in receipt line")
        if not line.startswith(prefix):
            raise ValueError("unexpected receipt nonce or protocol")
        if ended:
            raise ValueError("record after the effect dump")
        body = line[len(prefix):]
        if match := EFFECT.fullmatch(body):
            if int(match[1]) != len(effects) + 1:
                raise ValueError("effect sequence gap or duplicate")
            if match[3] == "other":
                raise ValueError("effect from an unexpected process")
            if match[3] == "kernel":
                raise ValueError("effect from the kernel: no B03 case has one")
            effects.append(f"{match[2]} {match[3]} {match[4]}")
        elif match := END.fullmatch(body):
            if int(match[1]) != len(effects) or int(match[2]) != 0:
                raise ValueError("effect log count mismatch or dropped records")
            ended = True
        elif effects:
            raise ValueError(f"event after the effect dump began: {body}")
        elif body.startswith("TOPOLOGY "):
            topology.append(body[len("TOPOLOGY "):])
        else:
            events.append(body)
    if not ended:
        raise ValueError("missing effect dump")
    check_outcome(tuple(events), tuple(effects))
    # Stock libcamera reopens devices mid-discovery; only the lab path keeps releases last.
    if CASES[case].image == "lab.cpio":
        check_release_suffix(tuple(effects))
    want = tuple(e.replace("{ipa}", ipa_digest) for e in CASES[case].events)
    if tuple(events) != want:
        raise ValueError(f"unexpected receipt sequence for {case}: {tuple(events)}")
    if _split_releases(effects) != _split_releases(expected_effects(case)):
        raise ValueError(f"unexpected effect records for {case}: {tuple(effects)}")
    want_topology = sorted(graph_records()) if case == "topology" else []
    if sorted(topology) != want_topology:
        raise ValueError("topology does not match the contract graph")
    return Receipt(tuple(events), tuple(effects), tuple(topology))


def check_rgb(text: str, nonce: str, case: str, returncode: int, development: bool = False) -> Receipt:
    """Verify an RGB case receipt: form, outcomes, port state, helper/supervisor roles and driver records."""
    if case not in RGB_CASES:
        raise ValueError(f"unknown RGB case {case!r}")
    if returncode != 0:
        raise ValueError(f"guest failed ({returncode=})")
    if KERNEL_FAULT.search(text):
        raise ValueError("kernel fault or warning report in serial log")
    lines = receipt_lines(text)
    if case == "rgb-front-halt-never":
        if not any(_stream().CANNOT_HALT.fullmatch(line) for line in lines):
            raise ValueError("rgb-front-halt-never: the driver's line 'can not be halted' is missing from the serial log")
    elif "can not be halted" in text:
        raise ValueError(f"{case}: unexpected halt failure: 'can not be halted' in the serial log")
    prefix = f"{PROTOCOL} {nonce} "
    events, effects, eff_records, end = [], [], [], None
    for line in lines:
        if not line.startswith("BOOK2_"):
            continue
        if NON_PRINTABLE.search(line):
            raise ValueError("control character in receipt line")
        if not line.startswith(prefix) or end is not None:
            raise ValueError("receipt line with another nonce, or after the effect count")
        body = line[len(prefix):]
        if body.startswith("EFFECT "):
            match = RGB_EFFECT.fullmatch(body)
            if match is None or int(match[1]) != len(effects) + 1:
                raise ValueError(f"malformed or out-of-order effect record: {body[:80]}")
            if match[2] != "1":
                raise ValueError(f"effect of instance {match[2]}: an RGB case runs on instance 1")
            if match[3] in ("launcher", "other"):
                raise ValueError(f"effect from disallowed role {match[3]}: {body[:80]}")
            effects.append(body)
            eff_records.append(f"{match[3]} {match[4]}")
        elif (match := END.fullmatch(body)) is not None:
            end = match
        elif effects:
            raise ValueError("event after the effect records")
        else:
            if body.startswith("LAUNCHERLOG ") and re.search(
                    r"\b(EACCES|Permission denied)\b|refused at stage \d+ \(-13\)", body):
                raise ValueError(f"Landlock or EACCES refusal in launcher/helper stderr: {body[:160]}")
            events.append(body)
    if end is None or int(end.group(1)) != len(effects) or int(end.group(2)) != 0:
        raise ValueError("effect count missing or wrong, or dropped records")
    if len(effects) > 4096:
        raise ValueError(f"effect count exceeds ceiling: {len(effects)}")
    spec = RGB_CASES[case]
    want = [re.escape(e) for e in PREFIX] + [r"VBLANK [0-9]+", "RESERVED"]
    want += [re.escape(f"FAULT_ARMED {fault}") for fault in spec.faults]
    pattern = "\n".join(want)
    for n in range(1, spec.launches + 1):
        audit_pat = r"(\n(AUDIT \S.*\n)*AUDIT_END [0-9]+ of [0-9]+)?" if development else ""
        ports_pat = [re.escape(f"PORTS 0 sensor={spec.front_port} receiver=0 backend=0")]
        ports_pat += [re.escape(f"PORTS {p} sensor=off receiver=0 backend=0") for p in range(1, 4)]
        pattern += "\n" + "\n".join((
            f"HOME_BOUND {n}",
            r"LAUNCHER_FDS 0,1,2,3",
            rf"HELPER launch={n} exited {spec.launcher_exit} stages=[0-9,-]+ stop=(?:0|none|[0-9]+) frames=[0-9]+ seq=(?:-|[0-9,]+) digest=(?:-|[0-9a-f]{{64}})(\nLAUNCHERLOG .*)*",
            r"(GUARD \S.*\n)*GUARD \S.*",
            rf"BOUND_CHECK {n} home=empty verdict=same{audit_pat}",
            *ports_pat,
            re.escape(f"RGB_PHASE {spec.outcomes[n - 1]}"),
            f"LAUNCHER_EXITED {spec.launcher_exit}",
        ))
    if re.fullmatch(pattern, "\n".join(events)) is None:
        raise ValueError(f"RGB receipt does not match contract for {case}: {' | '.join(events)[:400]}")
    if spec.launches == 1:
        segments = [eff_records]
    else:
        split_at = next((idx for idx, rec in enumerate(eff_records) if rec.startswith("supervisor link ")), None)
        if split_at is None:
            raise ValueError(f"{case}: missing between-launch link reset records")
        segments = [eff_records[:split_at], eff_records[split_at:]]
    for n in range(1, spec.launches + 1):
        helper_line = next(e for e in events if e.startswith(f"HELPER launch={n} "))
        m_hl = re.search(r" frames=([0-9]+) ", helper_line)
        helper_frames = int(m_hl[1])
        if spec.launcher_exit != 0 and helper_frames != 0:
            raise ValueError(f"{case}: nonzero exit reported {helper_frames} frames")
        if spec.outcomes[n - 1] == "released":
            imgu_frames = sum(1 for rec in segments[n - 1] if rec.startswith("kernel imgu 1 frame "))
            if imgu_frames < 4 or helper_frames != imgu_frames:
                raise ValueError(f"{case} launch {n}: helper frames {helper_frames} != imgu frames {imgu_frames}")
    _stream().check_rgb_effects(case, eff_records)
    return Receipt(tuple(events), tuple(effects), ())


def check_probe(text: str, nonce: str, case: str, returncode: int) -> Receipt:
    """Verify a standalone lab-fact probe receipt (outside the 63-case proof table)."""
    if case not in PROBE_CASES:
        raise ValueError(f"unknown probe case {case!r}")
    if returncode != 0:
        raise ValueError(f"guest failed ({returncode=})")
    if KERNEL_FAULT.search(text):
        raise ValueError("kernel fault or warning report in serial log")
    prefix = f"{PROTOCOL} {nonce} "
    events, effects, end = [], [], None
    for line in receipt_lines(text):
        if not line.startswith("BOOK2_"):
            continue
        if NON_PRINTABLE.search(line):
            raise ValueError("control character in receipt line")
        if not line.startswith(prefix) or end is not None:
            raise ValueError("unexpected receipt nonce, protocol, or record after effect dump")
        body = line[len(prefix):]
        if (match := EFFECT.fullmatch(body)) is not None:
            if int(match[1]) != len(effects) + 1:
                raise ValueError("effect sequence gap or duplicate")
            if match[3] not in ("supervisor", "worker"):
                raise ValueError(f"effect from unexpected role {match[3]}")
            effects.append(f"{match[2]} {match[3]} {match[4]}")
        elif (match := END.fullmatch(body)) is not None:
            if int(match[1]) != len(effects) or int(match[2]) != 0:
                raise ValueError("effect count mismatch or dropped records")
            end = match
        elif effects:
            raise ValueError(f"event after the effect dump began: {body}")
        else:
            events.append(body)
    if end is None:
        raise ValueError("missing effect dump")
    want_events = LAB + (
        "RO_LINK rdwr_errno=13 ro_open=ok guard_admit=0 ioctl_rc=0 guard_latch=none link_enabled=1",
        "GUARD none",
        "WORKER_EXITED 0",
    )
    if tuple(events) != want_events:
        raise ValueError(f"unexpected probe events for {case}: {tuple(events)}")
    want_effects = ("1 supervisor control canary", "1 worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x1")
    if tuple(effects) != want_effects:
        raise ValueError(f"unexpected probe effects for {case}: {tuple(effects)}")
    return Receipt(tuple(events), tuple(effects), ())


def _stream():
    # verify_stream imports this module, so it is imported where a stream case is looked up.
    import verify_stream

    return verify_stream


def _op():
    # verify_op imports this module, so it is imported where an op case is looked up.
    import verify_op

    return verify_op


def case_timeout(case: str) -> int:
    """The seconds a case's guest may run: an op case's OP_TIMEOUT, an RGB case's per launch, else TIMEOUT."""
    if case in RGB_CASES:
        return RGB_TIMEOUT * RGB_CASES[case].launches
    if case in _op().OP_CASES:
        return OP_TIMEOUT
    return TIMEOUT


def case_image(case: str) -> tuple[str, tuple[str, ...]]:
    """The image and kernel parameters of a B03 case, stream case, RGB case, op case, or standalone probe."""
    if case in CASES:
        return CASES[case].image, CASES[case].params
    if case in RGB_CASES or case in PROBE_CASES or case in _op().OP_CASES:
        return "lab.cpio", ()
    if case in _stream().STREAM_CASES:
        params = ("book2_lab_sim.imgu_absent=1",) if case == "imgu-fw-absent" else ()
        return _stream().STREAM_CASES[case].image, params
    raise ValueError(f"unknown discovery case {case!r}")


def qemu_args(kernel: Path, initramfs: Path, serial: Path, case: str, nonce: str) -> list[str]:
    for path in (kernel, initramfs, serial):
        if not path.is_relative_to("/tmp/opencode") or re.fullmatch(r"/[a-zA-Z0-9._/-]+", str(path)) is None:
            raise ValueError("QEMU input/output paths must be plain absolute scratch paths")
    known = (case in CASES or case in RGB_CASES or case in PROBE_CASES or
             case in _stream().STREAM_CASES or case in _op().OP_CASES)
    if not known or re.fullmatch(r"[0-9a-f]{32}", nonce) is None:
        raise ValueError("invalid discovery case or nonce")
    image, params = case_image(case)
    if initramfs.name != image:
        raise ValueError(f"{case} must boot {image}")
    append = " ".join(("console=ttyS0", "rdinit=/init", "panic=-1", "panic_on_warn=1",
                       "kasan.fault=panic", f"book2_case={case}", f"book2_nonce={nonce}") + params)
    return [
        run_guest.QEMU, "-machine", "q35,accel=tcg", "-m", "1024", "-smp", "1",
        "-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none", "-nic", "none",
        "-no-reboot", "-kernel", str(kernel), "-initrd", str(initramfs), "-serial", f"file:{serial}",
        "-append", append,
    ]


def vm_guard() -> None:
    result = subprocess.run((PGREP, "-f", PGREP_PATTERN), capture_output=True, text=True, timeout=10,
                            stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin", "LC_ALL": "C"})
    if result.returncode == 0:
        raise ValueError(f"another virtual machine runs on this host (process {' '.join(result.stdout.split())})")
    if result.returncode != 1:
        raise ValueError(f"could not check for another virtual machine (pgrep status {result.returncode})")


def judged_by() -> str:
    """The receipt line naming the SHA-256 of each file that judges a receipt, as this checkout holds them."""
    return "judged-by " + " ".join(
        f"{name}={hashlib.sha256((HERE / name).read_bytes()).hexdigest()}" for name in JUDGES)


def parse_judged_by(line: str) -> dict[str, str] | None:
    """The digests a judged-by line names, by file in its order, or None for any other line or a name named twice."""
    match = JUDGED_BY.fullmatch(line)
    if match is None:
        return None
    pairs = [pair.split("=") for pair in match[1].split()]
    names = [name for name, _ in pairs]
    return dict(pairs) if len(set(names)) == len(names) else None


def verify_build(build: Path, image: str, development: bool = False) -> tuple[Path, Path]:
    """Without DEVELOPMENT, only a full build is admitted: its manifest lists all four images, and it carries
    no DEVELOPMENT-ONLY stamp. With it, a stamp whose lines are each a trace or audit line, once, is admitted;
    an incremental line, or any other, is refused either way."""
    stamp = build / "DEVELOPMENT-ONLY"
    if stamp.exists() or stamp.is_symlink():
        lines = stamp.read_text().splitlines() if stamp.is_file() and not stamp.is_symlink() else []
        if (not development or not lines or len(set(lines)) != len(lines)
                or any(line not in DEVELOPMENT_BUILD_LINES for line in lines)):
            raise ValueError("development-only build (incremental mode, or a development build without "
                             "--development): make a full build for evidence")
    manifest = build / "build.sha256"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("missing build manifest")
    listed = {}
    for line in manifest.read_text().splitlines():
        digest, _, name = line.partition("  ")
        if re.fullmatch(r"[0-9a-f]{64}", digest) is None or "/" in name or name in listed:
            raise ValueError("malformed build manifest")
        listed[name] = digest
    if "bzImage" not in listed or image not in listed:
        raise ValueError(f"build manifest lacks bzImage or {image}")
    if not development and not set(EVIDENCE_IMAGES) <= set(listed):
        raise ValueError(f"build manifest lists {' '.join(sorted(listed))}, not the four images of a full build: "
                         "evidence needs a full build (--development runs a development build, not evidence)")
    for name, digest in listed.items():
        path = build / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"expected regular guest artifact: {name}")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"guest artifact digest mismatch: {name}")
    return build / "bzImage", build / image


def run_discovery(build: Path, receipt: Path, case: str, development: bool = False) -> Receipt:
    if os.geteuid() == 0:
        raise ValueError("run as an ordinary host user")
    vm_guard()
    # The judges are named as they were before the guest started; the verdict below must still be theirs.
    judges = judged_by()
    image, _ = case_image(case)
    kernel, initramfs = verify_build(build, image, development)
    nonce = secrets.token_hex(16)
    serial = receipt / "serial.log"
    args = qemu_args(kernel, initramfs, serial, case, nonce)
    receipt.mkdir(mode=0o700)
    stamp = f"development run of {case} from {build}: not evidence\n" if development else ""
    if development:
        (receipt / DEVELOPMENT_STAMP).write_text(stamp)
    env = {"PATH": "/usr/bin", "LC_ALL": "C", "HOME": str(receipt)}
    opts = dict(stdin=subprocess.DEVNULL, close_fds=True, env=env)
    version = subprocess.run((run_guest.QEMU, "--version"), capture_output=True, text=True,
                             check=True, timeout=10, **opts).stdout.splitlines()
    if not version or not (version[0] == run_guest.VERSION or version[0].startswith(run_guest.VERSION + " ")):
        raise ValueError("QEMU version drift: review the exact invocation before boot")
    (receipt / "invocation.txt").write_text(version[0] + "\n" + "\n".join(args) + "\n")
    with (receipt / "qemu.log").open("w") as log:
        result = subprocess.run(args, timeout=case_timeout(case), stdout=log, stderr=log, **opts)
    # The look before the boot cannot see a virtual machine that starts during the run: one still running when
    # the guest exits refuses the run; one that starts and ends within the run is not seen. The refusal also
    # states how the guest exited, so that a guest failure is not hidden behind it.
    try:
        vm_guard()
    except ValueError as error:
        raise ValueError(f"{error}; the guest exited with status {result.returncode}") from None
    if not serial.is_file() or serial.stat().st_size > MAX_SERIAL:
        raise ValueError("missing or oversized guest serial log")
    if case in CASES:
        digest = (build / "ipa_ipu3.sha256").read_text().strip() if (build / "ipa_ipu3.sha256").is_file() else "0" * 64
        verified = check_discovery(read_serial(serial), nonce, case, result.returncode, digest)
    elif case in RGB_CASES:
        verified = check_rgb(read_serial(serial), nonce, case, result.returncode, development=development)
    elif case in PROBE_CASES:
        verified = check_probe(read_serial(serial), nonce, case, result.returncode)
    elif case in _op().OP_CASES:
        verified = _op().check_op(read_serial(serial), nonce, case, result.returncode, development=development)
    else:
        verified = _stream().check_stream(read_serial(serial), nonce, case, result.returncode)
    if (after := judged_by()) != judges:
        before, now = parse_judged_by(judges), parse_judged_by(after)
        changed = [name for name in JUDGES if before.get(name) != now.get(name)]
        raise ValueError(f"a judging file changed during the run: {' '.join(changed)}")
    # A development receipt opens with the stamp's line, so it stays marked when copied alone. The judging
    # files' digests, as they were before the boot, follow the nonce line.
    (receipt / "verified.txt").write_text(
        stamp + f"{nonce} {case}\n" + judges + "\n" + "\n".join(verified.events + verified.effects) + "\n")
    return verified


def _verify_round_receipt(receipt_dir: Path, case: str, want_judges: str, ipa_digest: str | None) -> str:
    if receipt_dir.is_symlink() or not receipt_dir.is_dir():
        raise ValueError(f"missing or symlinked receipt directory for {case}: {receipt_dir}")
    stamp = receipt_dir / DEVELOPMENT_STAMP
    if stamp.exists() or stamp.is_symlink():
        raise ValueError(f"development stamp in evidence round for {case}: {stamp}")
    verified_path = receipt_dir / "verified.txt"
    serial_path = receipt_dir / "serial.log"
    for path in (verified_path, serial_path):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"missing or symlinked receipt file for {case}: {path}")
    lines = verified_path.read_text().splitlines()
    if len(lines) < 2 or lines[0].startswith("development run "):
        raise ValueError(f"invalid or development verified.txt header for {case}: {verified_path}")
    header_match = re.fullmatch(r"([0-9a-f]{32}) (\S+)", lines[0])
    if header_match is None or header_match[2] != case:
        raise ValueError(f"unexpected verified.txt header for {case}: {lines[0]!r}")
    nonce = header_match[1]
    if parse_judged_by(lines[1]) is None or lines[1] != want_judges:
        raise ValueError(f"judged-by mismatch for {case}: expected current judges")
    serial_text = read_serial(serial_path)
    if case in CASES:
        digest = ipa_digest
        if digest is None:
            ipa_line = next((line for line in lines if line.startswith("IPA_ROUTE threaded ")), None)
            if ipa_line is not None and re.fullmatch(r"IPA_ROUTE threaded ([0-9a-f]{64})", ipa_line):
                digest = ipa_line.split()[2]
            else:
                digest = "0" * 64
        verdict = check_discovery(serial_text, nonce, case, 0, digest)
    elif case in RGB_CASES:
        verdict = check_rgb(serial_text, nonce, case, 0, development=False)
    elif case in _op().OP_CASES:
        verdict = _op().check_op(serial_text, nonce, case, 0, development=False)
    elif case in _stream().STREAM_CASES:
        verdict = _stream().check_stream(serial_text, nonce, case, 0)
    else:
        raise ValueError(f"unknown proof case {case!r}")
    if list(verdict.events + verdict.effects) != lines[2:]:
        raise ValueError(f"{case}: verified.txt body does not match re-verified serial log")
    return nonce


def verify_rounds(round1_dir: Path, round2_dir: Path, expected_cases: Iterable[str] | None = None,
                  ipa_digest: str | None = None) -> dict[str, tuple[str, str]]:
    """Enforce Stage A item 58: two independent evidence rounds with distinct nonces and current judges."""
    for d in (round1_dir, round2_dir):
        if d.is_symlink() or not d.is_dir():
            raise ValueError(f"round directory must be an existing directory: {d}")
    if round1_dir.resolve() == round2_dir.resolve():
        raise ValueError("round1 and round2 directories must be distinct")
    cases = tuple((*CASES, *_stream().STREAM_CASES, *RGB_CASES, *_op().OP_CASES)
                  if expected_cases is None else expected_cases)
    if not cases or len(set(cases)) != len(cases):
        raise ValueError("expected_cases must be non-empty without duplicates")
    want_judges = judged_by()
    seen_dirs: set[Path] = set()
    seen_nonces: set[str] = set()
    out: dict[str, tuple[str, str]] = {}
    for case in cases:
        r1_dir = round1_dir / case
        r2_dir = round2_dir / case
        n1 = _verify_round_receipt(r1_dir, case, want_judges, ipa_digest)
        n2 = _verify_round_receipt(r2_dir, case, want_judges, ipa_digest)
        for resolved in (r1_dir.resolve(), r2_dir.resolve()):
            if resolved in seen_dirs:
                raise ValueError(f"duplicate or aliased receipt directory across rounds: {resolved}")
            seen_dirs.add(resolved)
        if n1 == n2 or n1 in seen_nonces or n2 in seen_nonces:
            raise ValueError(f"duplicate nonce across rounds for {case}: {n1} / {n2}")
        seen_nonces.add(n1)
        seen_nonces.add(n2)
        out[case] = (n1, n2)
    return out


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "--verify-rounds":
        try:
            nonces = verify_rounds(Path(argv[1]), Path(argv[2]))
        except (OSError, ValueError) as error:
            print(f"Round independence check refused: {error}", file=sys.stderr)
            return 1
        print(f"Verified 2 independent rounds across {len(nonces)} cases ({2 * len(nonces)} distinct nonces)")
        return 0
    development = argv[:1] == ["--development"]
    args = argv[1:] if development else argv
    if len(args) != 3:
        print("usage: run_discovery.py [--development] BUILD_DIR NEW_RECEIPT_DIR CASE", file=sys.stderr)
        return 1
    try:
        receipt = run_guest.scratch_path(args[1], exists=False)
        result = run_discovery(run_guest.scratch_path(args[0], exists=True), receipt, args[2], development)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Discovery guest proof refused: {error}", file=sys.stderr)
        return 1
    print(f"Verified discovery guest {args[2]}: {', '.join(result.events)}; {len(result.effects)} effect records")
    if development:
        print(f"Development run of {args[2]}, not evidence: {receipt / DEVELOPMENT_STAMP}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

import hashlib
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import run_discovery as rd
import verify_stream as vs


NONCE = "0123456789abcdef0123456789abcdef"
IR = "ov7251_4-0060"
BYTES = 399360
# The proof directory whose receipts are re-verified, by default this host's first proof on the shared
# ledger; the per-task receipts lie beside it. On the default path the tests that read them skip where it is
# absent; a path set in BOOK2_LAB_PROOF must exist.
PROOF_EXPLICIT = bool(os.environ.get("BOOK2_LAB_PROOF"))
PROOF = Path(os.environ.get("BOOK2_LAB_PROOF")
             or "/mnt/archledger-gp/artifacts/irlume/2026-11-30-1379-rung2-stage-a/final")
IPA_ROUTE = re.compile(r"IPA_ROUTE threaded ([0-9a-f]{64})")


def uapi_flags() -> tuple[str, ...]:
    root = os.environ.get("BOOK2_LAB_UAPI")
    if not root:
        return ()
    inc = Path(root) / "include"
    if not inc.is_dir():
        raise ValueError(f"BOOK2_LAB_UAPI names {root}, which lacks include/")
    return ("-isystem", str(inc))


def proof_or_skip(test, path, explicit):
    """PATH if it is a directory. Otherwise TEST skips when PATH is the default and fails when it was set."""
    if path.is_dir():
        return path
    if explicit:
        test.fail(f"BOOK2_LAB_PROOF names {path}, which is not a directory")
    test.skipTest(f"no proof directory at {path}: set BOOK2_LAB_PROOF to one")


def reverify_receipt(directory):
    """Re-verifies the receipt in DIRECTORY, named for its case, through the runner's three calls, and compares
    the verdict with its verified.txt. Returns the judges the receipt names, a frozenset of (file, digest)
    pairs, or None if it names none. A line naming other files than the current list is refused as such,
    before the verdict."""
    case = directory.name
    lines = (directory / "verified.txt").read_text().splitlines()
    header = re.fullmatch(r"([0-9a-f]{32}) " + re.escape(case), lines[0]) if lines else None
    if header is None:
        raise ValueError(f"{directory}: verified.txt does not open with the nonce line of {case}")
    judges, body = None, lines[1:]
    if body and (named := rd.parse_judged_by(body[0])) is not None:
        judges, body = frozenset(named.items()), body[1:]
        names, current = set(named), set(rd.JUDGES)
        if names != current:
            kind = ("a subset of the judging files of" if names < current else
                    "a superset of the judging files of" if names > current else "other judging files than")
            raise ValueError(f"{directory}: the receipt names {kind} the current list "
                             f"(missing {sorted(current - names)}, extra {sorted(names - current)})")
    text = rd.read_serial(directory / "serial.log")
    if case in rd.CASES:
        # The digest stands in the receipt's own IPA_ROUTE event, where the expected events hold {ipa}.
        digests = {match[1] for line in body if (match := IPA_ROUTE.fullmatch(line))}
        if len(digests) > 1:
            raise ValueError(f"{directory}: two IPA digests")
        verdict = rd.check_discovery(text, header[1], case, 0, digests.pop() if digests else "0" * 64)
    elif case in rd.RGB_CASES:
        verdict = rd.check_rgb(text, header[1], case, 0)
    elif case in rd._op().OP_CASES:
        verdict = rd._op().check_op(text, header[1], case, 0)
    else:
        verdict = vs.check_stream(text, header[1], case, 0)
    if list(verdict.events + verdict.effects) != body:
        raise ValueError(f"{directory}: the verdict differs from its verified.txt")
    return judges


def check_archive(proof, rounds):
    """Holds PROOF's SHA256SUMS to disk both ways: every listed path (normalized, no duplicates, no path
    escapes) must exist as a regular file, and every receipt's verified.txt and serial.log (plus qemu.log and
    invocation.txt when present) under ROUNDS must be listed and match its recorded digest."""
    listed = {}
    for line in (proof / "SHA256SUMS").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?(\S.*)", line)
        if match is None:
            raise ValueError(f"{proof}: malformed SHA256SUMS line: {line}")
        raw = match[2]
        if raw.startswith("/") or ".." in Path(raw).parts:
            raise ValueError(f"{proof}: unsafe path in SHA256SUMS: {raw}")
        norm = posixpath.normpath(raw)
        if norm in (".", "..") or norm.startswith("../"):
            raise ValueError(f"{proof}: unsafe path in SHA256SUMS: {raw}")
        if norm in listed:
            raise ValueError(f"{proof}: {norm} is listed twice in the proof's SHA256SUMS")
        listed[norm] = match[1]
    for path in sorted(listed):
        target = proof / path
        if target.is_symlink() or not target.is_file():
            raise ValueError(f"{proof}: {path} is listed in the proof's SHA256SUMS but missing")
    for round_ in rounds:
        for receipt in sorted(p for p in round_.iterdir() if p.is_dir()):
            names = ["verified.txt", "serial.log"]
            for opt in ("qemu.log", "invocation.txt"):
                if os.path.lexists(receipt / opt):
                    names.append(opt)
            for name in names:
                target = receipt / name
                path = str(target.relative_to(proof))
                if target.is_symlink() or not target.is_file():
                    raise ValueError(f"{proof}: {path} is not a regular file")
                if path not in listed:
                    raise ValueError(f"{proof}: {path} is not listed in the proof's SHA256SUMS")
                if hashlib.sha256(target.read_bytes()).hexdigest() != listed[path]:
                    raise ValueError(f"{proof}: {path} does not match the proof's SHA256SUMS")


def reverify_task_receipt(directory):
    """Re-verifies a per-task stream receipt in DIRECTORY, named for its case, from its serial log, and compares
    the verdict with the lines saved after its nonce line, which comes first, a judged-by line right after it
    left aside, as reverify_receipt does."""
    case = directory.name
    lines = (directory / "verified.txt").read_text().splitlines()
    header = re.fullmatch(r"([0-9a-f]{32}) " + re.escape(case), lines[0]) if lines else None
    if header is None:
        raise ValueError(f"{directory}: verified.txt does not open with the nonce line of {case}")
    body = lines[1:]
    if body and rd.parse_judged_by(body[0]) is not None:
        body = body[1:]
    verdict = vs.check_stream(rd.read_serial(directory / "serial.log"), header[1], case, 0)
    if list(verdict.events + verdict.effects) != body:
        raise ValueError(f"{directory}: the verdict differs from its verified.txt")


def reverify_proof(proof, current=False, required=tuple(rd.CASES), count=None):
    """Re-verifies every receipt of every round under PROOF, which holds at least two rounds, as each case
    runs twice. Each round holds every case of REQUIRED, by
    default the runner's discovery table (the stream cases differ between the proofs), COUNT receipts if
    given, and the same cases as the others. The receipts of all rounds are judged by one set of files with
    one set of digests, named in each or in none; with CURRENT, a named set must be this checkout's, digest
    for digest. A proof that holds a SHA256SUMS, as an archived proof does, is held to it before the
    re-verification; one without it (a per-task directory, a copy) needs none."""
    rounds = sorted(p for p in proof.iterdir() if p.is_dir() and re.fullmatch(r"round[0-9]+", p.name))
    if not rounds:
        raise ValueError(f"{proof}: no round directory")
    if (proof / "SHA256SUMS").is_file():
        check_archive(proof, rounds)
    if len(rounds) < 2:
        raise ValueError(f"{proof}: {len(rounds)} round directory, not at least 2: each case runs twice")
    here = frozenset(rd.parse_judged_by(rd.judged_by()).items())
    cases, judged = [], []
    for round_ in rounds:
        receipts = sorted(p for p in round_.iterdir() if p.is_dir())
        names = [receipt.name for receipt in receipts]
        if missing := sorted(set(required) - set(names)):
            raise ValueError(f"{round_}: the round lacks the cases {' '.join(missing)}")
        if count is not None and len(receipts) != count:
            raise ValueError(f"{round_}: {len(receipts)} receipts, not {count}")
        judges = {reverify_receipt(receipt) for receipt in receipts}
        if len(judges) != 1:
            raise ValueError(f"{round_}: receipts judged by different files, or named by some only: {judges}")
        if current and judges != {None} and judges != {here}:
            raise ValueError(f"{round_}: not judged by the current files: {sorted(next(iter(judges)))}")
        cases.append(names)
        judged.append(judges)
    if any(names != cases[0] for names in cases):
        raise ValueError(f"{proof}: the rounds hold different cases")
    if any(judges != judged[0] for judges in judged):
        raise ValueError(f"{proof}: the rounds were judged by different files")


def code_of(source):
    """C++ SOURCE without its comments, and with every string literal emptied."""
    return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"',
                  lambda m: '""' if m[0].startswith('"') else " ", source, flags=re.S)


def uses(source, name):
    """Whether NAME appears in SOURCE's code, outside comments and string literals."""
    return re.search(rf"\b{name}\b", code_of(source)) is not None


# A report field "<key>=" followed by std::to_string of something; the group is the argument.
REPORT_VALUE = r'{key}=" \+ std::to_string\(((?:[^()]|\([^()]*\))*)\)'


def report_values(source, key):
    """The arguments of std::to_string after each literal ending in KEY=, and whether a literal itself holds
    a value for KEY."""
    literal = re.search(rf'"[^"\n]*\b{key}=[0-9]', source) is not None
    return re.findall(REPORT_VALUE.format(key=key), source), literal


def run_worker_harness(test, source, flags=(), env=None):
    """Compiles SOURCE, which includes the stream worker, with the compiler FLAGS added, runs it with ENV added
    and returns its standard output; skips beside a virtual machine, as the host is shared with a workstream
    that runs them."""
    guard = subprocess.run(("pgrep", "-f", "(^|/)qemu-system-x86_64( |$)"), capture_output=True, text=True,
                           timeout=10)
    if guard.returncode != 1:
        test.skipTest(f"a virtual machine runs on this host (pgrep {guard.returncode}: {guard.stdout.split()}); "
                      "the worker harness is not compiled beside it")
    with tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as temp:
        path, binary = Path(temp) / "harness.cpp", Path(temp) / "harness"
        path.write_text(source)
        build = subprocess.run(
            ("g++", "-std=c++20", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-O1", *uapi_flags(), *flags,
             "-I", str(rd.HERE / "guest"), "-I", str(rd.HERE / "lab"), str(path), "-o", str(binary)),
            capture_output=True, text=True, timeout=120)
        test.assertEqual(build.returncode, 0, build.stderr)
        run = subprocess.run((str(binary),), capture_output=True, text=True, timeout=10,
                             env={"PATH": os.environ.get("PATH", "/usr/bin"), **(env or {})})
        test.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout


def frames(port=1, done=6, start_only=True, slot=lambda seq: seq % 32, size=lambda seq: BYTES):
    """The DMA records of one stream: start and done for each delivered frame, then one abandoned start."""
    records = []
    for seq in range(done):
        records.append(f"1 kernel dma {port} frame {seq} start")
        records.append(f"1 kernel dma {port} frame {seq} done slot {slot(seq)} bytes {size(seq)}")
    if start_only:
        records.append(f"1 kernel dma {port} frame {done} start")
    return records


def records(case, dma):
    """The expectation's exact lines as records of instance 1, with DMA where its rule line stands.

    DMA is one port's records, or a dict of each port's records for a case with a rule per port."""
    out = []
    for line in vs.expected_stream(case):
        if line.startswith("rule "):
            # A repeated rule's ends suffix is not part of the rule, as the verifier strips it.
            port = vs.parse_rule(line.split(" ends ", 1)[0]).port
            out += dma.get(port, []) if isinstance(dma, dict) else dma
        else:
            out.append("1 " + line)
    return out


# The driver lines two fault cases print, as in the first proof's serial logs: the pinned CIO2 driver's
# dev_err when the DMA does not halt, and the kernel core's dev_warn on the failed stop.
HALT_LINE = "[   12.965429] ipu3-cio2 book2-lab-cio2.1: DMA 0 can not be halted"
STOP_LINE = "[   10.964174] platform book2-lab-ov7251.1: disabling streaming failed (-5)"
DRIVER_LINES = {"halt-never": (HALT_LINE,), "sensor-stop-fail": (STOP_LINE,)}


def serial(case, effects, events=None, nonce=NONCE, dropped=0, driver=None):
    events = vs.STREAM_CASES[case].events if events is None else events
    prefix = f"{rd.PROTOCOL} {nonce} "
    lines = ["[    0.000000] Linux version 7.3.5 (guest)",
             "[    0.343733] rcu: \tRCU lockdep checking is enabled."]
    lines += DRIVER_LINES.get(case, ()) if driver is None else driver
    lines += [prefix + event for event in events]
    lines += [prefix + f"EFFECT {seq} {effect}" for seq, effect in enumerate(effects, 1)]
    lines.append(prefix + f"EFFECTS_END {len(effects)} dropped={dropped}")
    return "\n".join(lines) + "\n"


def stream_ir(dma=None, **kwargs):
    return serial("stream-ir", records("stream-ir", frames() if dma is None else dma), **kwargs)


def blocks(case, dma):
    """CASE's exact lines as records of instance 1, with DMA[i], one list of frame records, at the i-th rule line."""
    out, at = [], 0
    for line in vs.expected_stream(case):
        if line.startswith("rule "):
            out += dma[at]
            at += 1
        else:
            out.append("1 " + line)
    assert at == len(dma), (case, at, len(dma))
    return out


def start(seq):
    return f"1 kernel dma 1 frame {seq} start"


def done(seq, size=BYTES):
    return f"1 kernel dma 1 frame {seq} done slot {seq} bytes {size}"


SHORT = BYTES - 64
# frame-faults: sequences 0 and 1; frame 2 dropped; sequences 2, 3 and the start of 4; frame 5 short at its
# end; sequence 4's done and sequence 5; frame 7 stalls.
FAULT_BLOCKS = ([start(0), done(0), start(1), done(1)],
                [start(2), done(2), start(3), done(3), start(4)],
                [done(4, SHORT), start(5), done(5)])
# frame-repeat: sequences 0, 1 and the start of 2; frame 2 repeats frame 1 at its end; the stream goes on.
REPEAT_BLOCKS = ([start(0), done(0), start(1), done(1), start(2)],
                 [done(2), start(3), done(3), start(4), done(4), start(5), done(5), start(6), done(6), start(7)])
# The strobe and optics cases: sequences 0 to 5 until the worker's step after its fourth dequeue, then the
# frame it waits for, until the stop. A case without a step streams one block, as stream-ir does.
LIT = [r for seq in range(6) for r in (start(seq), done(seq))]
AFTER = [start(6)]
ONE_STREAM = (LIT + AFTER,)
STEP_BLOCKS = (LIT, AFTER)
# strobe-left-armed: two streams on port 1, each numbering its frames from 0.
TWO_STREAMS = (LIT, AFTER, LIT, AFTER + [done(6), start(7)])
OPTICS = "MODEL-OPTICS emitter dark detector off calibrated {} cutoff {} strobe {}"
OPTICS_BLOCKS = {"strobe-idle-then-stream": STEP_BLOCKS, "strobe-left-armed": TWO_STREAMS,
                 "cutoff-missing": STEP_BLOCKS, "detector-absent": ONE_STREAM, "detector-uncalibrated": ONE_STREAM}
STROBE = "0x9c090e"  # V4L2_CID_FLASH_STROBE_OE, V4L2_CID_FLASH_CLASS_BASE + 14
STREAM_ON = f"1 worker sensor {IR} stream-on"
STANDBY = f"1 worker sensor {IR} standby"


def swap(records, old, new):
    assert old in records, old
    return [new if r == old else r for r in records]


def without(records, *gone):
    assert all(g in records for g in gone), gone
    return [r for r in records if r not in gone]


def exchange(records, a, b):
    """RECORDS with every A and every B in each other's places."""
    assert a in records and b in records, (a, b)
    return [b if r == a else a if r == b else r for r in records]


def after(records, anchor, *new):
    at = records.index(anchor) + 1
    return records[:at] + list(new) + records[at:]


def empty_entry_dma():
    return frames(done=4, start_only=False) + ["1 kernel dma 1 frame 4 start"]


class StreamVerifierTests(unittest.TestCase):
    def test_extra_frames_pass(self):
        for done in (6, 7, 11):
            receipt = vs.check_stream(stream_ir(frames(done=done)), NONCE, "stream-ir", 0)
            self.assertEqual(receipt.events, vs.STREAM_CASES["stream-ir"].events)
        # A stop between frames abandons nothing.
        vs.check_stream(stream_ir(frames(done=8, start_only=False)), NONCE, "stream-ir", 0)

    def test_a_missing_first_frame_fails(self):
        late = [r for r in frames(done=8) if " frame 0 " not in r]
        with self.assertRaisesRegex(ValueError, "dma port 1"):
            vs.check_stream(stream_ir(late), NONCE, "stream-ir", 0)
        with self.assertRaisesRegex(ValueError, "dma port 1"):
            vs.check_stream(stream_ir(frames(done=5)), NONCE, "stream-ir", 0)
        gap = [r for r in frames(done=8) if " frame 3 " not in r]
        with self.assertRaisesRegex(ValueError, "dma port 1"):
            vs.check_stream(stream_ir(gap), NONCE, "stream-ir", 0)

    def test_a_frame_with_other_bytes_fails(self):
        short = frames(done=7, size=lambda seq: BYTES - 64 if seq == 3 else BYTES)
        with self.assertRaisesRegex(ValueError, "dma port 1"):
            vs.check_stream(stream_ir(short), NONCE, "stream-ir", 0)
        # An except suffix names a frame of another size; every other frame keeps the rule's size.
        rule = vs.parse_rule("rule dma port 1 done >=6 bytes 399360 first 6 slots 0,1,2,3,4,5 except 3 bytes 399296")
        self.assertEqual(rule.sizes, {3: 399296})
        vs.judge_rule(rule, [r.split(" ", 1)[1] for r in short])
        with self.assertRaisesRegex(ValueError, "bytes"):
            vs.judge_rule(rule, [r.split(" ", 1)[1] for r in frames(done=7)])
        for bad in ("rule dma port 1 done 6 bytes 399360 first 6 slots 0,1,2,3,4,5",
                    "rule dma port 1 done >=6 bytes 399360 first 5 slots 0,1,2,3,4,5",
                    "rule dma port x ignore", "rule dma port 1 done >=6 bytes 399360 first 1 slots 0 except 3"):
            with self.assertRaises(ValueError, msg=bad):
                vs.parse_rule(bad)

    def test_a_slot_out_of_order_fails(self):
        swapped = frames(done=7, slot=lambda seq: {2: 3, 3: 2}.get(seq, seq))
        with self.assertRaisesRegex(ValueError, "dma port 1"):
            vs.check_stream(stream_ir(swapped), NONCE, "stream-ir", 0)
        # A done needs the start of its own sequence first; only the last start may lack a done.
        unstarted = [r for r in frames(done=7) if r != "1 kernel dma 1 frame 4 start"]
        early = frames(done=7)
        early[8], early[9] = early[9], early[8]
        two_open = frames(done=7) + ["1 kernel dma 1 frame 8 start"]
        for dma in (unstarted, early, two_open):
            with self.assertRaisesRegex(ValueError, "dma port 1"):
                vs.check_stream(stream_ir(dma), NONCE, "stream-ir", 0)

    def test_kernel_role_is_accepted_in_a_stream_case(self):
        receipt = vs.check_stream(stream_ir(), NONCE, "stream-ir", 0)
        self.assertIn("1 kernel dma 1 frame 0 start", receipt.effects)
        self.assertIn(f"1 kernel dma 1 frame 5 done slot 5 bytes {BYTES}", receipt.effects)
        self.assertIn(f"1 worker sensor {IR} stream-on", receipt.effects)

    def test_non_task_records_carry_the_kernel_role(self):
        log = (rd.HERE / "kernel" / "book2-lab-sim" / "book2_lab_log.c").read_text()
        self.assertIn("!in_task() || (current->flags & PF_KTHREAD) ? -1 : task_tgid_nr(current)", log)
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        self.assertIn('tgid == -1 ? "kernel"', supervisor)
        # A frame record claimed by a process, or a record of any other process, fails the case.
        for claimed in ("worker", "supervisor", "other"):
            dma = [r.replace(" kernel ", f" {claimed} ", 1) if " frame 2 done" in r else r for r in frames()]
            with self.assertRaises(ValueError, msg=claimed):
                vs.check_stream(stream_ir(dma), NONCE, "stream-ir", 0)
        stray = records("stream-ir", frames()) + [f"1 other open {IR}"]
        with self.assertRaisesRegex(ValueError, "unexpected process"):
            vs.check_stream(serial("stream-ir", stray), NONCE, "stream-ir", 0)
        # The stream expectation itself names no other process and no process frame record. A fault
        # that fires at a frame is the kernel's; one that fires at a driver call (a register write of
        # the stop, an s_stream, the emitter transition an s_stream makes) is written in the worker's
        # ioctl, so it is the worker's. The supervisor writes only the one that fires at its own
        # control write, cutoff-missing at "cutoff engage".
        at_a_call = ("dma-halt-late", "dma-halt-never", "receiver-disable-stuck", "sensor-start-fail",
                     "sensor-stop-fail", "detector-absent")
        at_a_control = ("cutoff-missing",)
        for case in vs.STREAM_CASES:
            for line in vs.expected_stream(case):
                role = line.split(" ", 1)[0]
                self.assertIn(role, ("rule", "worker", "supervisor", "kernel"), line)
                if role in ("worker", "supervisor"):
                    self.assertNotRegex(line, r"^\S+ dma ", line)
                # The optics model writes from a process only: its records follow a call or a control write.
                if line.split(" ")[1:2] == ["model-optics"]:
                    self.assertIn(role, ("worker", "supervisor"), line)
                if fault := re.fullmatch(r"(\S+) fault (\S+) fired", line):
                    self.assertEqual(fault[1], "worker" if fault[2] in at_a_call else
                                     "supervisor" if fault[2] in at_a_control else "kernel", line)
                else:
                    self.assertNotRegex(line, r"^\S+ fault ", line)

    def test_b03_cases_refuse_the_kernel_role(self):
        effects = [(i + 1, e) for i, e in enumerate(rd.expected_effects("sim-controls"))]
        effects.append((len(effects) + 1, "1 kernel dma 1 frame 0 start"))
        prefix = f"{rd.PROTOCOL} {NONCE} "
        text = "\n".join([prefix + e for e in rd.CASES["sim-controls"].events] +
                         [prefix + f"EFFECT {seq} {e}" for seq, e in effects] +
                         [prefix + f"EFFECTS_END {len(effects)} dropped=0"]) + "\n"
        with self.assertRaisesRegex(ValueError, "kernel"):
            rd.check_discovery(text, NONCE, "sim-controls", 0)
        # The same receipt without the kernel record passes, so the kernel record alone refused it.
        rd.check_discovery(text.replace(prefix + f"EFFECT {len(effects)} 1 kernel dma 1 frame 0 start\n", "")
                           .replace(f"EFFECTS_END {len(effects)} ", f"EFFECTS_END {len(effects) - 1} "),
                           NONCE, "sim-controls", 0)
        for case in vs.STREAM_CASES:
            self.assertNotIn(case, rd.CASES)

    def test_unexpected_request_fails_the_case(self):
        events = vs.STREAM_CASES["empty-entry"].events
        cut = events.index("WORKER_READY") + 1
        refused = events[:cut] + ("ERROR_UNEXPECTED_REQUEST",)
        text = serial("empty-entry", records("empty-entry", []), events=refused)
        with self.assertRaisesRegex(ValueError, "UNEXPECTED_REQUEST"):
            vs.check_stream(text, NONCE, "empty-entry", 0)
        self.assertEqual(vs.STREAM_CASES["stream-ir"].faults, ())
        self.assertEqual(vs.STREAM_CASES["empty-entry"].faults, ("dma-empty-entry 4",))
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        self.assertIn('"UNEXPECTED_REQUEST"', supervisor)

    def test_a_wrong_report_fails(self):
        events = vs.STREAM_CASES["stream-ir"].events
        report = events.index("STREAM OK frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok streamoff=0")
        for wrong in ("STREAM OK frames=4 seq=2,3,4,6 sync=0-5 bytes=399360 words=ok streamoff=0",
                      "STREAM OK frames=4 seq=2,3,4,5 sync=0-4 bytes=399360 words=ok streamoff=0",
                      "STREAM OK frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=bad streamoff=0",
                      "STREAM FAIL dqbuf 110", "STREAM REPORT_INVALID"):
            bad = events[:report] + (wrong,) + events[report + 1:]
            with self.assertRaisesRegex(ValueError, "unexpected receipt sequence", msg=wrong):
                vs.check_stream(stream_ir(events=bad), NONCE, "stream-ir", 0)
        with self.assertRaises(ValueError):
            vs.check_stream(stream_ir(), NONCE, "stream-ir", 1)
        with self.assertRaises(ValueError):
            vs.check_stream(stream_ir(nonce="f" * 32), NONCE, "stream-ir", 0)
        with self.assertRaisesRegex(ValueError, "kernel fault"):
            vs.check_stream(stream_ir() + "WARNING: CPU: 0 PID: 0 at x.c:1 f+0x1/0x2\n", NONCE, "stream-ir", 0)
        with self.assertRaisesRegex(ValueError, "unknown stream case"):
            vs.check_stream(stream_ir(), NONCE, "topology", 0)

    def test_an_event_after_the_first_effect_record_fails(self):
        # The supervisor emits the events, then the effect dump, then its end.
        prefix = f"{rd.PROTOCOL} {NONCE} "
        lines = stream_ir().splitlines()
        ready, exited = lines.index(prefix + "WORKER_READY"), lines.index(prefix + "WORKER_EXITED 0")
        first = lines.index(prefix + "EFFECT 1 " + records("stream-ir", frames())[0])
        early = lines[:ready] + [lines[first]] + lines[ready:first] + lines[first + 1:]
        late = lines[:exited] + lines[exited + 1:first + 1] + [lines[exited]] + lines[first + 1:]
        for name, moved in (("effect 1 before WORKER_READY", early), ("WORKER_EXITED after effect 1", late)):
            with self.assertRaisesRegex(ValueError, "event after the effect dump began", msg=name):
                vs.check_stream("\n".join(moved) + "\n", NONCE, "stream-ir", 0)

    def test_empty_entry_is_judged_by_records(self):
        good = records("empty-entry", empty_entry_dma())
        receipt = vs.check_stream(serial("empty-entry", good), NONCE, "empty-entry", 0)
        self.assertIn("1 kernel dma 1 halted empty-entry", receipt.effects)
        self.assertIn("STREAM OK frames=2 seq=2,3 sync=0-4 bytes=399360 words=ok dqbuf=110 streamoff=0",
                      receipt.events)
        halted = good.index("1 kernel dma 1 halted empty-entry")
        self.assertEqual(good[halted - 1], "1 kernel fault dma-empty-entry fired")
        without_halt = good[:halted] + good[halted + 1:]
        delivered = records("empty-entry", empty_entry_dma() + [f"1 kernel dma 1 frame 4 done slot 4 bytes {BYTES}"])
        after_halt = good[:halted + 1] + ["1 kernel dma 1 frame 5 start"] + good[halted + 1:]
        without_fault = good[:halted - 1] + good[halted:]
        for name, effects in (("no halt", without_halt), ("frame 4 delivered", delivered),
                              ("frame after the halt", after_halt), ("no fault", without_fault)):
            with self.assertRaises(ValueError, msg=name):
                vs.check_stream(serial("empty-entry", effects), NONCE, "empty-entry", 0)
        # The fault fires at frame 4's start: a receipt without that start record fails.
        unstarted = records("empty-entry", frames(done=4, start_only=False))
        with self.assertRaisesRegex(ValueError, "expected start 4"):
            vs.check_stream(serial("empty-entry", unstarted), NONCE, "empty-entry", 0)

    # A rule line stands where the port's frame records stand: contiguous, at its position among the exact lines.
    def test_frame_records_after_standby_fail(self):
        good = records("stream-ir", frames(done=6, start_only=False))
        standby = good.index(f"1 worker sensor {IR} standby")
        # Frames 0 to 5 in place and frame 6 delivered after the sensor's standby: in sequence, out of place.
        late = good[:standby + 1] + ["1 kernel dma 1 frame 6 start",
                                     f"1 kernel dma 1 frame 6 done slot 6 bytes {BYTES}"] + good[standby + 1:]
        vs.check_stream(serial("stream-ir", records("stream-ir", frames(done=7, start_only=False))), NONCE,
                        "stream-ir", 0)
        moved = [r for r in good if " dma 1 frame " not in r]
        moved[moved.index(f"1 worker sensor {IR} standby") + 1:1] = frames()
        for name, effects in (("one frame after standby", late), ("every frame after standby", moved)):
            with self.assertRaisesRegex(ValueError, "unexpected effect records", msg=name):
                vs.check_stream(serial("stream-ir", effects), NONCE, "stream-ir", 0)

    def test_frame_records_before_the_canary_fail(self):
        rest = [r for r in records("stream-ir", frames()) if " dma 1 frame " not in r]
        with self.assertRaisesRegex(ValueError, "unexpected effect records"):
            vs.check_stream(serial("stream-ir", frames() + rest), NONCE, "stream-ir", 0)

    def test_frame_records_after_the_releases_fail(self):
        rest = [r for r in records("stream-ir", frames()) if " dma 1 frame " not in r]
        with self.assertRaisesRegex(ValueError, "unexpected effect records"):
            vs.check_stream(serial("stream-ir", rest + frames()), NONCE, "stream-ir", 0)

    # Releases compare as a multiset, but the worker releases its nodes only after its last other record.
    TERMINAL = "1 worker stage cio2 1 1 terminal 0x1555"
    RELEASES = ("1 worker release ov7251_4-0060", "1 worker release ipu3-csi2_1", "1 worker release ipu3-cio2_1")

    def test_a_stop_stage_after_the_releases_fails(self):
        good = records("stream-ir", frames())
        late = after(without(good, self.TERMINAL), self.RELEASES[-1], self.TERMINAL)
        self.assertEqual(late[-4:], [*self.RELEASES, self.TERMINAL])
        with self.assertRaisesRegex(ValueError, "worker record after a release for stream-ir: worker stage cio2"):
            vs.check_stream(serial("stream-ir", late), NONCE, "stream-ir", 0)
        # The releases among themselves may come in any order.
        vs.check_stream(serial("stream-ir", exchange(good, self.RELEASES[0], self.RELEASES[2])), NONCE, "stream-ir", 0)

    def test_a_stop_stage_between_two_releases_fails(self):
        between = after(without(records("stream-ir", frames()), self.TERMINAL), self.RELEASES[0], self.TERMINAL)
        self.assertEqual(between[-4:], [self.RELEASES[0], self.TERMINAL, *self.RELEASES[1:]])
        with self.assertRaisesRegex(ValueError, "worker record after a release for stream-ir: worker stage cio2"):
            vs.check_stream(serial("stream-ir", between), NONCE, "stream-ir", 0)

    def test_the_fault_before_frame_1_fails_empty_entry(self):
        good = records("empty-entry", empty_entry_dma())
        fault = "1 kernel fault dma-empty-entry fired"
        early = [r for r in good if r != fault]
        early.insert(early.index("1 kernel dma 1 frame 1 start"), fault)
        with self.assertRaisesRegex(ValueError, "unexpected effect records"):
            vs.check_stream(serial("empty-entry", early), NONCE, "empty-entry", 0)
        vs.check_stream(serial("empty-entry", good), NONCE, "empty-entry", 0)

    def test_disabled_link_refuses_streamon(self):
        # The first refused start has no enabled sensor link: ENOLINK (67) and no other errno.
        events = vs.STREAM_CASES["link-validate"].events
        report = next(e for e in events if e.startswith("STREAM "))
        self.assertTrue(report.startswith("STREAM OK disabled=67 default=32 size=22 code=22 streamon=0 "), report)
        good = records("link-validate", frames())
        vs.check_stream(serial("link-validate", good), NONCE, "link-validate", 0)
        for errno in (0, 1, 22, 32, 19, 107, 110):
            wrong = report.replace("disabled=67 ", f"disabled={errno} ", 1)
            bad = tuple(wrong if e == report else e for e in events)
            with self.assertRaisesRegex(ValueError, "unexpected receipt sequence", msg=errno):
                vs.check_stream(serial("link-validate", good, events=bad), NONCE, "link-validate", 0)
        # The refused starts write no sensor record: the only stream-on is the fifth start's.
        stream_on = [line for line in vs.expected_stream("link-validate") if line.endswith(" stream-on")]
        self.assertEqual(stream_on, [f"worker sensor {IR} stream-on"])

    def test_a_mixed_queue_report_fails(self):
        # The shared-channel report names counts only: IR completions after the front queue starts
        # and after it stops, and the front buffers dequeued.
        events = vs.STREAM_CASES["shared-channel"].events
        report = "STREAM OK ir-after-start=0 ir-after-stop=0 front=4"
        self.assertIn(report, events)
        good = records("shared-channel", {})
        vs.check_stream(serial("shared-channel", good), NONCE, "shared-channel", 0)
        for wrong in ("STREAM OK ir-after-start=1 ir-after-stop=0 front=4",
                      "STREAM OK ir-after-start=0 ir-after-stop=2 front=4",
                      "STREAM OK ir-after-start=0 ir-after-stop=0 front=3",
                      "STREAM OK ir-after-start=0 ir-after-stop=0 front=4 seq=2,3,4,5",
                      "STREAM OK ir-after-start=0 ir-after-stop=0 front=4 bytes=mixed",
                      "STREAM OK frames=4 seq=2,3,4,5 ir-after-start=0 ir-after-stop=0 front=4",
                      "STREAM OK ir-after-start=0 ir-after-stop=0 front=4 words=ok"):
            bad = tuple(wrong if e == report else e for e in events)
            with self.assertRaisesRegex(ValueError, "unexpected receipt sequence", msg=wrong):
                vs.check_stream(serial("shared-channel", good, events=bad), NONCE, "shared-channel", 0)

    def test_ignore_claims_nothing_about_frame_records(self):
        ir, front = frames(port=1, done=9), frames(port=0, done=3, size=lambda seq: 6469632)
        rule = vs.parse_rule("rule dma port 1 ignore")
        vs.judge_rule(rule, [r.split(" ", 1)[1] for r in ir])
        placed = records("shared-channel", {1: ir, 0: front})
        none = records("shared-channel", {})
        # Interleaved: the two ports' records alternate and fall between exact lines, before and
        # after the stops, as the one channel delivers them in the order the frames end.
        mixed = list(none)
        canary = mixed.index("1 supervisor control canary")
        for i, r in enumerate(ir):
            mixed.insert(canary + 1 + 2 * i, r)
        stop = mixed.index("1 worker sensor ov5693_2-0036 standby")
        for i, r in enumerate(front):
            mixed.insert(stop - 6 + 2 * i, r)
        self.assertNotEqual(mixed, placed)
        # Out of their usual order too: a done without its start, sequences that do not count from 0.
        odd = none[:3] + ["1 kernel dma 1 frame 7 done slot 9 bytes 1", "1 kernel dma 0 frame 3 start"] + none[3:]
        for name, effects in (("in place", placed), ("no frames", none), ("interleaved", mixed), ("odd", odd)):
            receipt = vs.check_stream(serial("shared-channel", effects), NONCE, "shared-channel", 0)
            self.assertEqual(len(receipt.effects), len(effects), name)
        # The exact lines around them are still compared in order.
        on = [i for i, r in enumerate(mixed) if r.endswith(" stream-on")]
        swapped = list(mixed)
        swapped[on[0]], swapped[on[1]] = swapped[on[1]], swapped[on[0]]
        missing = [r for r in mixed if r != "1 worker sensor ov5693_2-0036 standby"]
        extra = mixed[:canary + 3] + ["1 worker sensor ov7251_4-0060 standby"] + mixed[canary + 3:]
        for name, effects in (("swapped", swapped), ("missing", missing), ("extra", extra)):
            with self.assertRaisesRegex(ValueError, "unexpected effect records", msg=name):
                vs.check_stream(serial("shared-channel", effects), NONCE, "shared-channel", 0)
        # An ignored port's frame record is still the kernel's: no process writes one.
        claimed = [r.replace(" kernel ", " worker ", 1) if r == ir[4] else r for r in placed]
        with self.assertRaisesRegex(ValueError, "claimed by a process"):
            vs.check_stream(serial("shared-channel", claimed), NONCE, "shared-channel", 0)
        # A halt still ends the port's frames.
        halted = none[:3] + ["1 kernel dma 1 halted empty-entry", "1 kernel dma 1 frame 0 start"] + none[3:]
        with self.assertRaisesRegex(ValueError, "after the halt"):
            vs.check_stream(serial("shared-channel", halted), NONCE, "shared-channel", 0)

    def test_the_new_cases_judge_their_records(self):
        for case, dma in (("stream-front", frames(port=0, size=lambda seq: 6469632)), ("try-fmt", []),
                          ("link-validate", frames())):
            vs.check_stream(serial(case, records(case, dma)), NONCE, case, 0)
        # stream-front's frames are on the front port with the front size.
        with self.assertRaisesRegex(ValueError, "dma port 0"):
            vs.check_stream(serial("stream-front", records("stream-front", frames(port=0))), NONCE, "stream-front", 0)
        # try-fmt changes no state: any frame record or format record fails it.
        for extra in ("1 kernel dma 1 frame 0 start", "1 worker fmt ipu3-cio2_1 video 0x47337069 640x480 832 399360"):
            effects = records("try-fmt", [])
            effects.insert(4, extra)
            with self.assertRaises(ValueError, msg=extra):
                vs.check_stream(serial("try-fmt", effects), NONCE, "try-fmt", 0)
        self.assertEqual(next(e for e in vs.STREAM_CASES["try-fmt"].events if e.startswith("STREAM ")),
                         "STREAM OK unknown=0x47337069/640x480/832/399360 large=4224x3136/5440/17059840 "
                         "odd=641x481/832/400192 zero=0x0/0/0 planes=1 field=1 colorspace=11")
        self.assertEqual(next(e for e in vs.STREAM_CASES["stream-front"].events if e.startswith("STREAM ")),
                         "STREAM OK frames=4 seq=2,3,4,5 sync=0-5 bytes=6469632 words=ok streamoff=0")

    def faulted(self, case, effects=None, events=None):
        """CASE's receipt with EFFECTS, by default its expectation with a full IR stream where its rule stands."""
        effects = records(case, frames()) if effects is None else effects
        return vs.check_stream(serial(case, effects, events=events), NONCE, case, 0)

    def refused(self, case, effects, name, events=None, message="unexpected"):
        with self.assertRaisesRegex(ValueError, message, msg=name):
            self.faulted(case, effects, events)

    def test_a_timeout_record_with_streamoff_zero_passes(self):
        good = records("halt-never", frames())
        receipt = self.faulted("halt-never", good)
        self.assertIn("STREAM OK frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok streamoff=0", receipt.events)
        timeout = good.index("1 worker stage cio2 1 1 dma-halt timeout")
        self.assertEqual(good[timeout - 1], "1 worker fault dma-halt-never fired")
        self.assertIn("1 worker stage cio2 1 1 terminal 0x1595", good)
        # The late halt is a halt: its poll succeeds, and its stop is stream-ir's but for the fault record.
        late = records("halt-late", frames())
        self.faulted("halt-late", late)
        self.assertEqual([r for r in late if " fault " not in r], records("stream-ir", frames()))
        ok = [r.replace("dma-halt timeout", "dma-halt ok") for r in good]
        full = [r.replace("terminal 0x1595", "terminal 0x1555") for r in good]
        silent = [r for r in good if " fault " not in r]
        for name, effects in (("an ok halt", ok), ("a full bitmap", full), ("no fault record", silent)):
            self.refused("halt-never", effects, name)
        self.refused("halt-late", [r.replace("dma-halt ok", "dma-halt timeout") for r in late], "a late timeout")
        # STREAMOFF returns 0 although the DMA never halted: any other result fails the case.
        events = vs.STREAM_CASES["halt-never"].events
        for streamoff in ("110", "5"):
            bad = tuple(e.replace("streamoff=0", f"streamoff={streamoff}") for e in events)
            self.refused("halt-never", good, streamoff, events=bad, message="unexpected receipt sequence")

    def test_a_stuck_readback_passes_only_with_its_stuck_line(self):
        stuck = "1 worker stage cio2 1 1 receiver-readback stuck irqmask=0 irqen=0 csirx=0 mipibe=1"
        good = records("receiver-stuck", frames())
        self.faulted("receiver-stuck", good)
        self.assertEqual(good[good.index(stuck) - 1], "1 worker fault receiver-disable-stuck fired")
        self.assertIn("1 worker stage cio2 1 1 terminal 0x1565", good)
        variants = {
            "a readback ok": stuck.replace("stuck irqmask=0 irqen=0 csirx=0 mipibe=1", "ok"),
            "the backend read as 0": stuck.replace("mipibe=1", "mipibe=0"),
            "the receiver stuck instead": stuck.replace("csirx=0 mipibe=1", "csirx=1 mipibe=0"),
            "hexadecimal values": stuck.replace("mipibe=1", "mipibe=0x1"),
        }
        for name, line in variants.items():
            self.refused("receiver-stuck", [line if r == stuck else r for r in good], name)
        self.refused("receiver-stuck", [r.replace("terminal 0x1565", "terminal 0x1555") for r in good],
                     "a full bitmap")
        self.refused("receiver-stuck", [r for r in good if r != stuck], "no readback")
        # The stuck backend shows in the PORTS line after the case, and stream-ir's line fails it.
        events = vs.STREAM_CASES["receiver-stuck"].events
        self.assertIn("PORTS 1 sensor=standby receiver=0 backend=1", events)
        bad = tuple(e.replace("backend=1", "backend=0") for e in events)
        self.refused("receiver-stuck", good, "a disabled backend", events=bad, message="unexpected receipt sequence")

    def test_sensor_start_fail_requires_no_standby(self):
        good = records("sensor-start-fail", [])
        receipt = self.faulted("sensor-start-fail", good)
        self.assertIn("STREAM OK streamon=5", receipt.events)
        order = [r for r in good if " stage " in r]
        self.assertEqual(order[0], "1 worker stage cio2 1 1 sensor-start error -5")
        self.assertEqual(order[-2:], ["1 worker stage cio2 1 1 buffers-returned 4 queued",
                                      "1 worker stage cio2 1 1 terminal 0x1554"])
        self.assertFalse([r for r in good if r.endswith((" standby", " sensor-start ok", " stream-on"))])
        failed = good.index(f"1 worker sensor {IR} stream-on failed")
        error = good.index("1 worker stage cio2 1 1 sensor-start error -5")
        variants = {
            "a standby after the failed start": good[:error] + [f"1 worker sensor {IR} standby"] + good[error:],
            "a standby at the end": good[:-3] + [f"1 worker sensor {IR} standby"] + good[-3:],
            "a started sensor": [r.replace("stream-on failed", "stream-on") for r in good],
            "a start recorded ok": [r.replace("sensor-start error -5", "sensor-start ok") for r in good],
            "a frame record": good[:failed + 1] + ["1 kernel dma 1 frame 0 start"] + good[failed + 1:],
            "the strobe after the failure": good[:failed - 1] + [good[failed], good[failed - 1]] + good[failed + 1:],
            "buffers returned as errors": [r.replace("4 queued", "4 error") for r in good],
            "a stop's stage 0": [r.replace("terminal 0x1554", "terminal 0x1555") for r in good],
        }
        for name, effects in variants.items():
            self.refused("sensor-start-fail", effects, name)
        events = vs.STREAM_CASES["sensor-start-fail"].events
        for wrong in ("STREAM OK streamon=0", "STREAM FAIL streamon 5", vs.IR_STREAM):
            bad = tuple(wrong if e == "STREAM OK streamon=5" else e for e in events)
            self.refused("sensor-start-fail", good, wrong, events=bad, message="unexpected receipt sequence")

    def test_sensor_stop_fail_requires_the_failed_record(self):
        failed, returned = f"1 worker sensor {IR} standby failed", "1 worker stage cio2 1 1 sensor-stop returned"
        good = records("sensor-stop-fail", frames())
        self.faulted("sensor-stop-fail", good)
        self.assertEqual(good.index(failed) + 1, good.index(returned))
        self.assertNotIn(f"1 worker sensor {IR} standby", good)
        self.assertIn("1 worker stage cio2 1 1 terminal 0x1555", good)
        at = good.index(failed)
        variants = {
            "a standby instead": [r.replace("standby failed", "standby") for r in good],
            "no failed record": [r for r in good if r != failed],
            "a standby beside it": good[:at + 1] + [f"1 worker sensor {IR} standby"] + good[at + 1:],
            "the failure after the return": good[:at] + [returned, failed] + good[at + 2:],
            "no fault record": [r for r in good if " fault " not in r],
        }
        for name, effects in variants.items():
            self.refused("sensor-stop-fail", effects, name)
        # The driver's returned call alone, as stream-ir records it, is not this case's stop.
        self.refused("sensor-stop-fail", records("stream-ir", frames()), "stream-ir's records")
        events = vs.STREAM_CASES["sensor-stop-fail"].events
        self.assertIn("PORTS 1 sensor=streaming receiver=0 backend=0", events)
        bad = tuple(e.replace("sensor=streaming", "sensor=standby") for e in events)
        self.refused("sensor-stop-fail", good, "a sensor in standby", events=bad, message="unexpected receipt sequence")

    def test_halt_never_requires_the_drivers_halt_line(self):
        good = records("halt-never", frames())
        vs.check_stream(serial("halt-never", good), NONCE, "halt-never", 0)
        for name, driver in (("no driver line", ()), ("the line in a process's text", ("can not be halted",)),
                             ("another device's line", (HALT_LINE.replace("ipu3-cio2", "ipu3-imgu"),)),
                             # The pinned driver names its one DMA channel, CIO2_DMA_CHAN 0 (ipu3-cio2.h:306,
                             # ipu3-cio2.c:543), on the case's CIO2 device, instance 1.
                             ("another channel's line", (HALT_LINE.replace("DMA 0", "DMA 1"),)),
                             ("another instance's line", (HALT_LINE.replace("book2-lab-cio2.1", "book2-lab-cio2.2"),))):
            with self.assertRaisesRegex(ValueError, "can not be halted", msg=name):
                vs.check_stream(serial("halt-never", good, driver=driver), NONCE, "halt-never", 0)

    def test_only_halt_never_logs_a_failed_halt(self):
        # The driver's halt failure belongs to halt-never alone: a case whose DMA halts, the late halt among
        # them, fails with the line in its serial log, wherever it stands, and passes without it.
        for case in ("stream-ir", "halt-late", "sensor-stop-fail"):
            good = records(case, frames())
            vs.check_stream(serial(case, good), NONCE, case, 0)
            for line in (HALT_LINE, "can not be halted"):
                with self.assertRaisesRegex(ValueError, f"{case}: unexpected halt failure", msg=(case, line)):
                    vs.check_stream(serial(case, good, driver=DRIVER_LINES.get(case, ()) + (line,)), NONCE, case, 0)

    def test_only_sensor_stop_fail_logs_a_failed_disable(self):
        good = records("sensor-stop-fail", frames())
        vs.check_stream(serial("sensor-stop-fail", good), NONCE, "sensor-stop-fail", 0)
        for name, driver in (("no driver line", ()), ("another errno", (STOP_LINE.replace("-5", "-22"),)),
                             ("the line in a process's text", ("disabling streaming failed (-5)",)),
                             # The modeled IR sensor, the OV7251 of instance 1, is the one whose stop fails.
                             ("another sensor's line", (STOP_LINE.replace("ov7251", "ov5693"),)),
                             ("another instance's line", (STOP_LINE.replace("ov7251.1", "ov7251.2"),)),
                             ("another bus's line", (STOP_LINE.replace("platform", "i2c"),))):
            with self.assertRaisesRegex(ValueError, "disabling streaming failed", msg=name):
                vs.check_stream(serial("sensor-stop-fail", good, driver=driver), NONCE, "sensor-stop-fail", 0)
        for case in ("stream-ir", "halt-never"):
            for line in (STOP_LINE, "disabling streaming failed"):
                with self.assertRaisesRegex(ValueError, "disabling streaming failed", msg=(case, line)):
                    vs.check_stream(serial(case, records(case, frames()), driver=DRIVER_LINES.get(case, ()) + (line,)),
                                    NONCE, case, 0)

    def frame_case(self, case, dma, events=None):
        return vs.check_stream(serial(case, blocks(case, dma), events=events), NONCE, case, 0)

    def frame_refused(self, case, dma, name, events=None, message="unexpected|dma port"):
        with self.assertRaisesRegex(ValueError, message, msg=name):
            self.frame_case(case, dma, events)

    def report_refused(self, case, wrong, dma):
        events = vs.STREAM_CASES[case].events
        report = next(e for e in events if e.startswith("STREAM "))
        bad = tuple(wrong if e == report else e for e in events)
        self.frame_refused(case, dma, wrong, events=bad, message="unexpected receipt sequence")

    def test_short_frame_keeps_bytesused(self):
        # The short frame is sequence 4. Its buffer keeps bytesused 399360, the format's size, because the
        # driver reads the bytes received (ipu3-cio2.c:578) only to compare them with the payload and warn
        # (:589-592); the worker refuses any other bytesused,
        # so the short frame shows only as a last word the DMA never wrote.
        receipt = self.frame_case("frame-faults", FAULT_BLOCKS)
        report = next(e for e in receipt.events if e.startswith("STREAM "))
        self.assertIn(" short=4 ", report)
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        body = worker.split("std::string frame_faults()", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("whole_frames(c)", body)
        self.assertIn("c.bytes != std::set<unsigned> {kIr.sizeimage}", worker)
        # The done record carries the bytes the DMA wrote, 399296; every other frame keeps 399360.
        rule = next(line for line in vs.expected_stream("frame-faults") if line.startswith("rule ")).split(" ends ")[0]
        self.assertTrue(rule.endswith(f" bytes {BYTES} first 6 slots 0,1,2,3,4,5 except 4 bytes {SHORT}"), rule)
        full = (FAULT_BLOCKS[0], FAULT_BLOCKS[1], [done(4)] + FAULT_BLOCKS[2][1:])
        other = (FAULT_BLOCKS[0], FAULT_BLOCKS[1][:-2] + [done(3, SHORT), start(4)], FAULT_BLOCKS[2])
        self.frame_refused("frame-faults", full, "a whole frame 5")
        self.frame_refused("frame-faults", other, "another frame short")
        for wrong in ("short=none", "short=5", "short=4,5", "short=4 bytes=399296"):
            self.report_refused("frame-faults", report.replace("short=4", wrong), FAULT_BLOCKS)

    def test_a_dropped_frame_shows_in_the_words(self):
        good = blocks("frame-faults", FAULT_BLOCKS)
        drop = "1 kernel fault frame-drop fired"
        # The drop one frame early, at frame 1's start, gives the same report: sequences 0 and 1 go to dummy
        # entries the worker never sees. Only the first block's end, done 1, refuses it.
        self.frame_case("frame-faults", FAULT_BLOCKS)
        early = ([start(0), done(0)], [start(1), done(1)] + FAULT_BLOCKS[1], FAULT_BLOCKS[2])
        self.frame_refused("frame-faults", early, "the drop at frame 1", message="ends with")
        report = next(e for e in vs.STREAM_CASES["frame-faults"].events if e.startswith("STREAM "))
        self.assertIn(" pairs=2:3,3:4,4:5,5:6 ", report)
        for wrong in ("pairs=2:2,3:3,4:4,5:5", "pairs=2:3,3:4,4:5,5:5", "pairs=3:3,4:4,5:5,6:6"):
            self.report_refused("frame-faults", report.replace("pairs=2:3,3:4,4:5,5:6", wrong), FAULT_BLOCKS)
        # The drop stands between the first two blocks of frame records, before the short frame's record: a
        # drop record after the short one, after the stall, with no frame record before it, or missing fails.
        short = "1 kernel fault frame-short fired"
        swapped = [short if r == drop else drop if r == short else r for r in good]
        merged = blocks("frame-faults", (FAULT_BLOCKS[0] + FAULT_BLOCKS[1], [], FAULT_BLOCKS[2]))
        first = blocks("frame-faults", ([], FAULT_BLOCKS[0] + FAULT_BLOCKS[1], FAULT_BLOCKS[2]))
        no_drop = [r for r in good if r != drop]
        stall = good.index("1 kernel fault frame-stall fired")
        after_stall = [r for r in good[:stall + 1] if r != drop] + [drop] + good[stall + 1:]
        for name, effects in (("the drop after the short", swapped), ("no frame between the drop and the short", merged),
                              ("no frame before the drop", first), ("no drop record", no_drop),
                              ("the drop after the stall", after_stall)):
            with self.assertRaisesRegex(ValueError, "unexpected effect records", msg=name):
                vs.check_stream(serial("frame-faults", effects), NONCE, "frame-faults", 0)

    def test_a_repeated_frame_shows_in_the_words(self):
        receipt = self.frame_case("frame-repeat", REPEAT_BLOCKS)
        report = next(e for e in receipt.events if e.startswith("STREAM "))
        self.assertEqual(report, "STREAM OK frames=4 pairs=2:1,3:3,4:4,5:5 repeat=2")
        for wrong in ("OK frames=4 pairs=2:2,3:3,4:4,5:5 repeat=none", "OK frames=4 pairs=2:1,3:3,4:4,5:5 repeat=none",
                      "OK frames=4 pairs=2:1,3:3,4:4,5:5 repeat=3", "OK frames=4 pairs=2:3,3:3,4:4,5:5 repeat=2"):
            self.report_refused("frame-repeat", "STREAM " + wrong, REPEAT_BLOCKS)
        # The repeat stands between two blocks of frame records, during the stream: before the first frame
        # record, after the standby, or missing, it fails.
        good = blocks("frame-repeat", REPEAT_BLOCKS)
        fault = "1 kernel fault frame-repeat fired"
        rest = [r for r in good if r != fault]
        standby = rest.index(f"1 worker sensor {IR} standby")
        for name, effects in (("before every frame", blocks("frame-repeat", ([], REPEAT_BLOCKS[0] + REPEAT_BLOCKS[1]))),
                              ("after every frame", blocks("frame-repeat", (REPEAT_BLOCKS[0] + REPEAT_BLOCKS[1], []))),
                              ("after the standby", rest[:standby + 1] + [fault] + rest[standby + 1:]),
                              ("no repeat record", rest)):
            with self.assertRaisesRegex(ValueError, "unexpected effect records", msg=name):
                vs.check_stream(serial("frame-repeat", effects), NONCE, "frame-repeat", 0)
        # The repeated frame is whole: a short done fails it.
        self.frame_refused("frame-repeat", (REPEAT_BLOCKS[0], [done(2, SHORT)] + REPEAT_BLOCKS[1][1:]), "short")

    def test_a_stalled_frame_times_out(self):
        good = blocks("frame-faults", FAULT_BLOCKS)
        stall = "1 kernel fault frame-stall fired"
        self.assertEqual(good[good.index(stall) - 1], done(5))
        self.assertEqual(good[good.index(stall) + 1], f"1 worker sensor {IR} standby")
        self.assertEqual(sum(" done " in r for r in good), 6)
        # Exactly six done records, nothing after sequence 5's: a seventh done fails, and so does any frame
        # record after the stall record.
        self.frame_refused("frame-faults", (FAULT_BLOCKS[0], FAULT_BLOCKS[1], FAULT_BLOCKS[2] + [start(6), done(6)]),
                           "a seventh frame")
        self.frame_refused("frame-faults", (FAULT_BLOCKS[0], FAULT_BLOCKS[1], FAULT_BLOCKS[2][:-2]), "five frames")
        after = good[:good.index(stall) + 1] + [start(6)] + good[good.index(stall) + 1:]
        with self.assertRaisesRegex(ValueError, "unexpected effect records"):
            vs.check_stream(serial("frame-faults", after), NONCE, "frame-faults", 0)
        no_stall = [r for r in good if r != stall]
        with self.assertRaisesRegex(ValueError, "unexpected effect records"):
            vs.check_stream(serial("frame-faults", no_stall), NONCE, "frame-faults", 0)
        # The report: the fifth dequeue timed out (110) and no FRAME_SYNC event past sequence 5 arrived by
        # its end. The timeout alone proves nothing, because no buffer is queued; the records prove the stall.
        report = next(e for e in vs.STREAM_CASES["frame-faults"].events if e.startswith("STREAM "))
        self.assertTrue(report.endswith(" dq=110 stalled=1"), report)
        for wrong in (" dq=110 stalled=0", " dq=0 stalled=1", " dq=110"):
            self.report_refused("frame-faults", report.replace(" dq=110 stalled=1", wrong), FAULT_BLOCKS)

    def test_each_block_ends_where_its_rule_says(self):
        # Each occurrence of a repeated rule names the last frame record of its block, so a fault record is pinned
        # to the frame event before it.
        ends = [line.split(" ends ", 1)[1] for line in vs.expected_stream("frame-faults") if line.startswith("rule ")]
        self.assertEqual(ends, ["done 1", "start 4", "done 5"])
        ends = [line.split(" ends ", 1)[1:] for line in vs.expected_stream("frame-repeat") if line.startswith("rule ")]
        self.assertEqual(ends, [["start 2"], []])
        self.frame_case("frame-faults", FAULT_BLOCKS)
        self.frame_case("frame-repeat", REPEAT_BLOCKS)
        a, b, c = FAULT_BLOCKS
        wrong_faults = {
            "the drop between start 1 and done 1": (a[:-1], a[-1:] + b, c),
            "the drop after start 2": (a + b[:1], b[1:], c),
            "the drop after done 2": (a + b[:2], b[2:], c),
            "the short after done 4": (a, b + c[:1], c[1:]),
            "the short before start 4": (a, b[:-1], b[-1:] + c),
        }
        for name, dma in wrong_faults.items():
            self.frame_refused("frame-faults", dma, name, message="ends with")
        r0, r1 = REPEAT_BLOCKS
        wrong_repeats = {
            "the repeat after done 2": (r0 + r1[:1], r1[1:]),
            "the repeat after done 1": (r0[:-1], r0[-1:] + r1),
        }
        for name, dma in wrong_repeats.items():
            self.frame_refused("frame-repeat", dma, name, message="ends with")

    def test_a_repeated_rule_resumes_the_port(self):
        # Every frame record lies in one of the port's blocks: one outside all of them fails.
        good = blocks("frame-faults", FAULT_BLOCKS)
        canary, standby = good.index("1 supervisor control canary"), good.index(f"1 worker sensor {IR} standby")
        moved = [r for r in good if r != done(5)]
        for name, effects in (("before the canary", moved[:canary] + [done(5)] + moved[canary:]),
                              ("after the standby", moved[:standby] + [done(5)] + moved[standby:]),
                              ("between the releases", moved[:-1] + [done(5)] + moved[-1:])):
            with self.assertRaisesRegex(ValueError, "unexpected effect records", msg=name):
                vs.check_stream(serial("frame-faults", effects), NONCE, "frame-faults", 0)
        # The rule judges the union of the blocks: the count, the slots and the starts span them.
        self.frame_refused("frame-faults", (FAULT_BLOCKS[0], FAULT_BLOCKS[1][:-1], FAULT_BLOCKS[2]),
                           "a done without its start in the block before")
        # A second rule for the port must repeat the first line exactly but for its ends suffix, stand apart
        # from it, and every occurrence but the last must say where its block ends.
        rule = "rule dma port 1 done >=6 bytes 399360 first 6 slots 0,1,2,3,4,5"
        base = list(vs.expected_stream("stream-ir"))
        at = base.index(rule)

        def twice(first, second, between=("kernel fault frame-drop fired",)):
            return base[:at] + [first, *between, second] + base[at + 1:]

        bad = {
            "another rule": twice(rule + " ends done 1", rule.replace(">=6", "=6")),
            "another rule, both with ends": twice(rule + " ends done 1", rule.replace(">=6", "=6") + " ends done 5"),
            "an ignore": twice(rule + " ends done 1", "rule dma port 1 ignore"),
            "an ignore with ends": twice("rule dma port 1 ignore ends done 1", "rule dma port 1 ignore"),
            "no line between": twice(rule + " ends done 1", rule, between=()),
            "no ends on the first": twice(rule, rule),
            "a malformed ends": twice(rule + " ends stop 1", rule),
        }
        original = vs.expected_stream
        for name, lines in bad.items():
            vs.expected_stream = lambda case, lines=lines: tuple(lines)
            try:
                with self.assertRaisesRegex(ValueError, "two rules|no exact line between|ends|malformed", msg=name):
                    vs.check_stream(stream_ir(), NONCE, "stream-ir", 0)
            finally:
                vs.expected_stream = original

    def optics_case(self, case, dma=None, events=None):
        return self.frame_case(case, OPTICS_BLOCKS[case] if dma is None else dma, events)

    def optics_refused(self, case, variants):
        for name, effects in variants.items():
            with self.assertRaisesRegex(ValueError, "unexpected effect records|dma port", msg=name):
                vs.check_stream(serial(case, effects), NONCE, case, 0)

    def events_refused(self, case, replace):
        events = vs.STREAM_CASES[case].events
        for old, new in replace:
            self.assertIn(old, events, old)
            bad = tuple(x for e in events for x in ((new,) if e == old and new else () if e == old else (e,)))
            self.report_refused_events(case, bad, f"{old} -> {new}")

    def report_refused_events(self, case, events, name):
        self.frame_refused(case, OPTICS_BLOCKS[case], name, events=events, message="unexpected receipt sequence")

    def test_an_idle_write_writes_nothing(self):
        case = "strobe-idle-then-stream"
        receipt = self.optics_case(case)
        good = blocks(case, OPTICS_BLOCKS[case])
        idle_ctrl, idle = f"1 worker ctrl {IR} {STROBE}=1", f"1 worker sensor {IR} strobe cached=1 write=none"
        on = good.index(STREAM_ON)
        # Written while idle, the value is cached: the control's record, then the model's, with no register
        # write and no emitter record before STREAMON.
        self.assertEqual(good[good.index(idle_ctrl) + 1], idle)
        self.assertLess(good.index(idle), on)
        self.assertFalse([r for r in good[:on] if " model-optics " in r and not r.endswith(" calibrated")])
        # STREAMON reapplies the cache before the streaming bit, then the emitter lights and the detector sees it.
        self.assertEqual(good[on - 1], f"1 worker sensor {IR} strobe cached=1 write=on")
        self.assertEqual(good[on + 1:on + 3], ["1 worker model-optics emitter lit", "1 worker model-optics detector on"])
        # Written while streaming, the value reaches the register and darkens the emitter.
        streaming = good.index(f"1 worker ctrl {IR} {STROBE}=0")
        self.assertEqual(good[streaming + 1:streaming + 4], [f"1 worker sensor {IR} strobe cached=0 write=off",
                                                             "1 worker model-optics emitter dark",
                                                             "1 worker model-optics detector off"])
        self.assertIn(OPTICS.format(1, "released", 0), receipt.events)
        self.assertIn("STREAM OK idle-strobe=1 frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok "
                      "streaming-strobe=0 streamoff=0", receipt.events)
        lit = "1 worker model-optics emitter lit"
        self.optics_refused(case, {
            "a register write while idle": swap(good, idle, idle.replace("write=none", "write=on")),
            "the emitter lit while idle": after(good, idle, lit),
            "no record of the idle write": without(good, idle),
            "a second record for the cached value": after(good, idle, idle),
            "the cache not reapplied": swap(good, f"1 worker sensor {IR} strobe cached=1 write=on",
                                            f"1 worker sensor {IR} strobe cached=0 write=off"),
            "the emitter before the streaming bit": exchange(good, STREAM_ON, lit),
            "the streaming write only cached": swap(good, f"1 worker sensor {IR} strobe cached=0 write=off",
                                                    f"1 worker sensor {IR} strobe cached=0 write=none"),
            "the emitter left lit by the streaming write": without(good, "1 worker model-optics emitter dark",
                                                                   "1 worker model-optics detector off"),
        })
        # Each readback is the cached value.
        report = next(e for e in receipt.events if e.startswith("STREAM "))
        self.events_refused(case, ((report, report.replace("idle-strobe=1", "idle-strobe=0")),
                                   (report, report.replace("streaming-strobe=0", "streaming-strobe=1")),
                                   (OPTICS.format(1, "released", 0), OPTICS.format(1, "released", 1))))

    def test_a_left_cache_lights_the_next_stream(self):
        case = "strobe-left-armed"
        receipt = self.optics_case(case)
        good = blocks(case, TWO_STREAMS)
        ons = [i for i, r in enumerate(good) if r == STREAM_ON]
        self.assertEqual(len(ons), 2)
        # One write, while idle; each STREAMON writes the cached 1 and lights the emitter.
        self.assertEqual([r for r in good if f" {STROBE}=" in r], [f"1 worker ctrl {IR} {STROBE}=1"])
        for on in ons:
            self.assertEqual(good[on - 1], f"1 worker sensor {IR} strobe cached=1 write=on")
            self.assertEqual(good[on + 1:on + 3], ["1 worker model-optics emitter lit", "1 worker model-optics detector on"])
        self.assertEqual(good[ons[0] + 3], "1 worker stage cio2 1 1 sensor-start ok")
        self.assertEqual(good[ons[1] + 3], "1 worker stage cio2 1 2 sensor-start ok")
        self.assertEqual([r for r in good if " terminal " in r], ["1 worker stage cio2 1 1 terminal 0x1555",
                                                                  "1 worker stage cio2 1 2 terminal 0x1555"])
        self.assertEqual(next(e for e in receipt.events if e.startswith("MODEL-OPTICS ")), OPTICS.format(1, "engaged", 1))
        # Each stream is judged from its own stream-on: its frames number from 0 and land in slots 0 to 5,
        # where the first stream's numbering, carried on, would refuse the second.
        rule = vs.parse_rule("rule dma port 1 done >=6 bytes 399360 first 6 slots 0,1,2,3,4,5")
        union = [r.split(" ", 1)[1] for block in TWO_STREAMS for r in block]
        with self.assertRaisesRegex(ValueError, "start of frame 0 where frame 6 was due"):
            vs.judge_rule(rule, union)

        def lit(first):
            return [r for seq in range(first, first + 6)
                    for r in (start(seq), f"1 kernel dma 1 frame {seq} done slot {seq - first} bytes {BYTES}")]

        a, b = LIT, AFTER
        unfinished = [r for r in a if r != done(3)]
        wrong = {
            "the second stream numbered on from the first": (a, b, lit(7), [start(13)]),
            "a start of the first stream left without its done": (unfinished, b, a, b),
            "two starts left open at the first stop": (a, b + [start(7)], a, b),
            "five frames in the second stream": (a, b, a[:-2], [start(5)]),
            "the second stream in other slots": (a, b, [r.replace("slot 2 ", "slot 7 ") for r in a], b),
        }
        for name, dma in wrong.items():
            self.frame_refused(case, dma, name, message="dma port 1")
        # A stream's last block needs no ends; every other block names its last frame record.
        ends = [line.split(" ends ", 1)[1:] for line in vs.expected_stream(case) if line.startswith("rule ")]
        self.assertEqual(ends, [["done 5"], [], ["done 5"], []])
        self.frame_refused(case, (a + b, [], a, b), "the cutoff after frame 6's start", message="unexpected|ends with")
        self.frame_refused(case, (a[:-1], a[-1:] + b, a, b), "the cutoff before done 5", message="ends with")
        # The second stream's first block still needs its ends: only a stream's last block goes without.
        lines = list(vs.expected_stream(case))
        third = [i for i, line in enumerate(lines) if line.startswith("rule ")][2]
        bare = lines[:third] + [lines[third].split(" ends ", 1)[0]] + lines[third + 1:]
        original = vs.expected_stream
        vs.expected_stream = lambda name: tuple(bare)
        try:
            with self.assertRaisesRegex(ValueError, "without its ends"):
                vs.check_stream(serial(case, good), NONCE, case, 0)
        finally:
            vs.expected_stream = original
        # The second stream lights from the cache alone: dark, or written from 0, it fails.
        second = ons[1]
        self.optics_refused(case, {
            "the second stream dark": good[:second + 1] + good[second + 3:],
            "the second stream from a cache of 0": good[:second - 1] + [f"1 worker sensor {IR} strobe cached=0 write=off"] +
            good[second:second + 1] + good[second + 3:],
        })
        report = next(e for e in receipt.events if e.startswith("STREAM "))
        self.events_refused(case, ((report, report.replace(" strobe=1 ", " strobe=0 ")),
                                   (report, report.replace("stream2=4:2,3,4,5:0-5", "stream2=4:8,9,10,11:6-11"))))

    def test_the_cutoff_ends_emission_and_release_lets_it_return(self):
        case = "strobe-left-armed"
        good = blocks(case, TWO_STREAMS)
        engaged, released = "1 supervisor model-optics cutoff engaged", "1 supervisor model-optics cutoff released"
        dark, off = "1 supervisor model-optics emitter dark", "1 supervisor model-optics detector off"
        at = [i for i, r in enumerate(good) if r == engaged]
        self.assertEqual(len(at), 2)
        # The cutoff darkens the emitter while the sensor streams: frame records follow it until the stop.
        for i in at:
            self.assertEqual(good[i + 1:i + 3], [dark, off])
            self.assertEqual(good[i + 3], start(6))
        standbys = [i for i, r in enumerate(good) if r == STANDBY]
        for i in standbys:
            self.assertNotIn("model-optics", good[i + 1])
        # Released while the sensor is in standby, the emitter stays dark: the next optics record is the
        # second stream's lit, after its stream-on.
        rel = good.index(released)
        self.assertLess(standbys[0], rel)
        self.assertEqual(next(r for r in good[rel + 1:] if " model-optics " in r), "1 worker model-optics emitter lit")
        first_dark = good.index(dark)
        self.optics_refused(case, {
            "the cutoff leaving the emitter lit": good[:first_dark] + good[first_dark + 2:standbys[0] + 1] +
            ["1 worker model-optics emitter dark", "1 worker model-optics detector off"] + good[standbys[0] + 1:],
            "the release lighting the emitter in standby": after(good, released, "1 supervisor model-optics emitter lit"),
            "no release": without(good, released),
            "a cutoff the worker wrote": [r.replace("1 supervisor model-optics cutoff", "1 worker model-optics cutoff")
                                          for r in good],
        })
        self.events_refused(case, ((OPTICS.format(1, "engaged", 1), OPTICS.format(1, "released", 1)),
                                   (OPTICS.format(1, "engaged", 1), OPTICS.format(1, "engaged", 1).replace("dark", "lit"))))

    def test_a_missing_cutoff_keeps_the_emitter_lit(self):
        case = "cutoff-missing"
        receipt = self.optics_case(case)
        good = blocks(case, OPTICS_BLOCKS[case])
        fired, missing = "1 supervisor fault cutoff-missing fired", "1 supervisor model-optics cutoff missing"
        self.assertEqual(good[good.index(fired) + 1], missing)
        self.assertNotIn("1 supervisor model-optics cutoff engaged", good)
        # Nothing darkens the emitter until the stop, while frames go on.
        standby = good.index(STANDBY)
        self.assertEqual(good[good.index(missing) + 1], start(6))
        self.assertEqual([r for r in good if " emitter " in r], ["1 worker model-optics emitter lit",
                                                                 "1 worker model-optics emitter dark"])
        self.assertEqual(good[standby + 1:standby + 3], ["1 worker model-optics emitter dark",
                                                         "1 worker model-optics detector off"])
        self.assertEqual(next(e for e in receipt.events if e.startswith("MODEL-OPTICS ")),
                         OPTICS.format(1, "released", 1))
        self.optics_refused(case, {
            "the cutoff engaged": swap(good, missing, "1 supervisor model-optics cutoff engaged"),
            "the emitter darkened at the cutoff": after(without(good, "1 worker model-optics emitter dark",
                                                                "1 worker model-optics detector off"),
                                                        missing, "1 supervisor model-optics emitter dark",
                                                        "1 supervisor model-optics detector off"),
            "no fault record": without(good, fired),
            "the fault after its effect": exchange(good, fired, missing),
            "the emitter left lit after the stop": without(good, "1 worker model-optics emitter dark",
                                                           "1 worker model-optics detector off"),
        })
        self.events_refused(case, ((OPTICS.format(1, "released", 1), OPTICS.format(1, "engaged", 1)),))

    def test_an_absent_detector_leaves_a_mismatch(self):
        case = "detector-absent"
        receipt = self.optics_case(case)
        good = blocks(case, OPTICS_BLOCKS[case])
        calibrated = good.index("1 supervisor model-optics detector calibrated")
        # The detector is calibrated and present until the emitter's first transition fires the fault; from then
        # on the emitter is lit and dark with no detector record: a mismatch only the records show.
        self.assertFalse([r for r in good[calibrated + 1:] if " model-optics detector " in r])
        lit = good.index("1 worker model-optics emitter lit")
        self.assertEqual(good[lit - 1], STREAM_ON)
        self.assertEqual(good[lit + 1], "1 worker fault detector-absent fired")
        self.assertEqual(good[good.index(STANDBY) + 1], "1 worker model-optics emitter dark")
        optics = next(e for e in receipt.events if e.startswith("MODEL-OPTICS "))
        self.assertTrue(optics.endswith("emitter dark detector off calibrated 1 cutoff released strobe 1"), optics)
        self.optics_refused(case, {
            "a detector record when lit": after(good, "1 worker fault detector-absent fired",
                                                "1 worker model-optics detector on"),
            "a detector record when dark": after(good, "1 worker model-optics emitter dark",
                                                 "1 worker model-optics detector off"),
            "no fault record": without(good, "1 worker fault detector-absent fired"),
            "the fault before the emitter": exchange(good, good[lit], good[lit + 1]),
            "no emitter": without(good, "1 worker model-optics emitter lit", "1 worker model-optics emitter dark"),
        })
        self.events_refused(case, ((optics, optics.replace("calibrated 1", "calibrated 0")),
                                   ("DETECTOR_CALIBRATED", None)))

    def test_an_uncalibrated_detector_records_nothing(self):
        case = "detector-uncalibrated"
        receipt = self.optics_case(case)
        good = blocks(case, OPTICS_BLOCKS[case])
        self.assertFalse(vs.STREAM_CASES[case].calibrate)
        self.assertNotIn("DETECTOR_CALIBRATED", receipt.events)
        self.assertFalse([r for r in good if " model-optics detector" in r])
        self.assertEqual([r for r in good if " model-optics " in r], ["1 worker model-optics emitter lit",
                                                                       "1 worker model-optics emitter dark"])
        self.assertEqual(next(e for e in receipt.events if e.startswith("MODEL-OPTICS ")),
                         OPTICS.format(0, "released", 1))
        self.optics_refused(case, {
            "a calibration": ["1 supervisor model-optics detector calibrated"] + good,
            "a detector record when lit": after(good, "1 worker model-optics emitter lit",
                                                "1 worker model-optics detector on"),
            "a detector record when dark": after(good, "1 worker model-optics emitter dark",
                                                 "1 worker model-optics detector off"),
        })
        events = vs.STREAM_CASES[case].events
        ready = events.index("WORKER_READY")
        self.report_refused_events(case, events[:ready] + ("DETECTOR_CALIBRATED",) + events[ready:], "a calibration")
        self.events_refused(case, ((OPTICS.format(0, "released", 1), OPTICS.format(1, "released", 1)),))

    def imgu_receipt(self, case, effects=None, report=None):
        """CASE's receipt with EFFECTS, by default its expectation with the front frames imgu-import captures,
        and with REPORT in place of its report line."""
        dma = frames(port=0, done=3, size=lambda seq: 6469632) if case == "imgu-import" else []
        effects = records(case, dma) if effects is None else effects
        events = vs.STREAM_CASES[case].events
        if report is not None:
            events = tuple("STREAM " + report if e.startswith("STREAM ") else e for e in events)
        return vs.check_stream(serial(case, effects, events=events), NONCE, case, 0)

    def test_imgu_records_are_exact(self):
        for case in ("imgu-pipe", "imgu-import"):
            good = records(case, frames(port=0, done=3, size=lambda seq: 6469632) if case == "imgu-import" else [])
            self.imgu_receipt(case, good)
            imgu = [r for r in good if r.split(" ")[2:3] == ["imgu"]]
            # Every streamon waits for the nodes still stopped, the fifth starts the pipe, the first STREAMOFF
            # stops it and each node's own STREAMOFF returns its held buffers with ERROR.
            for line in ("1 worker imgu 1 streamon input waiting 4", "1 worker imgu 1 streamon 3a_stat waiting 0",
                         "1 worker imgu 1 start", "1 worker imgu 1 stop", "1 worker imgu 1 enable input 1",
                         "1 worker imgu 1 returned 3a_stat 0 error"):
                self.assertIn(line, imgu, (case, line))
            self.assertLess(good.index("1 worker imgu 1 start"), good.index("1 kernel imgu 1 frame 1 out=1 vf=1 stat=1"))
            self.assertLess(good.index("1 kernel imgu 1 frame 1 out=1 vf=1 stat=1"), good.index("1 worker imgu 1 stop"))
            # Each record missing, doubled, moved past its neighbour or written by another role fails the case.
            for i, record in enumerate(imgu):
                variants = {"missing": without(good, record), "doubled": after(good, record, record),
                            "claimed": swap(good, record, record.replace(" worker ", " supervisor ", 1)
                                            .replace(" kernel ", " worker ", 1))}
                if i + 1 < len(imgu):
                    variants["moved"] = exchange(good, record, imgu[i + 1])
                for name, effects in variants.items():
                    with self.assertRaisesRegex(ValueError, "unexpected effect records", msg=(case, name, record)):
                        self.imgu_receipt(case, effects)
            # A record of the other pipe is not the route's.
            other = swap(good, "1 worker imgu 1 start", "1 worker imgu 0 start")
            with self.assertRaisesRegex(ValueError, "unexpected effect records"):
                self.imgu_receipt(case, other)
        # One input drives one frame: imgu-import queues one input and sees one frame.
        frames_of = lambda case: [line for line in vs.expected_stream(case) if " frame " in line and " imgu " in line]
        self.assertEqual(frames_of("imgu-pipe"), ["kernel imgu 1 frame 1 out=1 vf=1 stat=1",
                                                  "kernel imgu 1 frame 2 out=2 vf=2 stat=2"])
        self.assertEqual(frames_of("imgu-import"), ["kernel imgu 1 frame 1 out=1 vf=1 stat=1"])
        # The output buffer held at the stop returns with ERROR.
        self.assertIn("worker imgu 1 returned output 1 error", vs.expected_stream("imgu-pipe"))

    def test_imgu_receipt_requires_pinned_colorimetry_and_statistics(self):
        reports = {
            "imgu-pipe": "OK busy=16 frames=2 in=0,0 out=1,2 vf=1,2 stat=1,2 params=1 "
                         "statsize=125664 words=ok color=11/0/0/0,8/0/0/0,8/0/0/0 stats=ok streamoff=0",
            "imgu-import": "OK front=2 frames=1 in=0 out=1 vf=1 stat=1 params=0 "
                           "statsize=125664 words=ok color=11/0/0/0,8/0/0/0,8/0/0/0 stats=ok streamoff=0",
        }
        for case, report in reports.items():
            self.imgu_receipt(case, report=report)
            for wrong in (report.replace("11/0/0/0", "8/0/0/0"),
                          report.replace("stats=ok ", "")):
                with self.assertRaises(ValueError):
                    self.imgu_receipt(case, report=wrong)

    def test_imgu_reqbufs_and_stream_records_are_exact(self):
        for case, count, input_memory in (("imgu-pipe", 2, 1), ("imgu-import", 1, 4)):
            front = frames(port=0, done=3, size=lambda seq: 6469632) if case == "imgu-import" else []
            good = records(case, front)
            requests = (
                f"1 worker imgu 1 reqbufs input {count} {input_memory} 0",
                "1 worker imgu 1 reqbufs parameters 1 1 0",
                *(f"1 worker imgu 1 reqbufs {node} {count} 1 0"
                  for node in ("output", "viewfinder", "3a_stat")),
            )
            nodes = ("input", "parameters", "output", "viewfinder", "3a_stat")
            starts = tuple(f"1 worker imgu 1 streamon {node} result 0" for node in nodes)
            stops = tuple(f"1 worker imgu 1 streamoff {node} result 0"
                          for node in ("output", "input", "parameters", "viewfinder", "3a_stat"))
            self.imgu_receipt(case, good)
            for record in requests + starts + stops:
                self.assertIn(record, good, (case, record))
                with self.assertRaisesRegex(ValueError, "unexpected effect records"):
                    self.imgu_receipt(case, without(good, record))
            self.assertEqual([record for record in good if record in requests + starts + stops],
                             list(requests + starts + stops))

    def test_imgu_clean_stop_is_0x555555(self):
        case = "imgu-pipe"
        good = records(case, [])
        terminal = "1 worker stage imgu 1 1 terminal 0x555555"
        self.assertIn(terminal, good)
        for stage in ("stop-event ok", "sp0-idle ok", "sp0-terminated ok", "isp-idle ok",
                      "hw-cleanup ok", "powerdown", "subdev-stop ok", "node-stop 3a_stat returned 0"):
            record = f"1 worker stage imgu 1 1 {stage}"
            self.assertLess(good.index(record), good.index(terminal))
            with self.assertRaisesRegex(ValueError, "unexpected effect records"):
                self.imgu_receipt(case, without(good, record))
        with self.assertRaisesRegex(ValueError, "unexpected effect records"):
            self.imgu_receipt(case, swap(good, terminal, terminal.replace("0x555555", "0x554000")))

    def test_imgu_stop_faults_keep_streamoff_zero(self):
        cases = (
            ("imgu-stop-sp0-idle", "imgu-sp0-idle-timeout", "sp0-idle timeout", 0x555559),
            ("imgu-stop-sp0-term", "imgu-sp0-not-terminated", "sp0-terminated not-terminated", 0x555565),
            ("imgu-stop-isp-idle", "imgu-isp-idle-timeout", "isp-idle timeout", 0x555595),
            ("imgu-stop-cleanup", "imgu-cleanup-timeout", "hw-cleanup timeout", 0x555655),
        )
        for case, fault, failure, bitmap in cases:
            with self.subTest(case=case):
                self.assertIn(case, vs.STREAM_CASES)
                self.assertEqual(vs.STREAM_CASES[case].faults, (fault,))
                good = records(case, [])
                self.imgu_receipt(case, good)
                stage = f"1 worker stage imgu 1 1 {failure}"
                self.assertIn(stage, good)
                self.assertIn(f"1 worker stage imgu 1 1 terminal {bitmap:#x}", good)
                self.assertIn("1 worker imgu 1 streamoff output result 0", good)
                with self.assertRaisesRegex(ValueError, "unexpected effect records"):
                    self.imgu_receipt(case, without(good, stage))

    def test_imgu_start_refusals_distinguish_unstarted_nodes_and_device(self):
        for case, bitmap, failure in (
            ("imgu-fw-start-fail", "0x554000", "start-fail css -22"),
            ("imgu-subdev-fmt-fail", "0x550000", "node-start-failed input -22"),
        ):
            with self.subTest(case=case):
                self.assertIn(case, vs.STREAM_CASES)
                good = records(case, [])
                self.imgu_receipt(case, good)
                for stage in (failure, "device-stop not-reached streaming=0", f"terminal {bitmap}"):
                    record = f"1 worker stage imgu 1 1 {stage}"
                    self.assertIn(record, good)
                    with self.assertRaisesRegex(ValueError, "unexpected effect records"):
                        self.imgu_receipt(case, without(good, record))
                self.assertFalse(any("stage imgu 1 1 powerdown" in line for line in good))

    def test_imgu_missing_firmware_refuses_before_worker_launch(self):
        case = "imgu-fw-absent"
        self.assertIn(case, vs.STREAM_CASES)
        verdict = self.imgu_receipt(case)
        self.assertIn("IMGU_ABSENT", verdict.events)
        self.assertNotIn("WORKER_READY", verdict.events)
        self.assertFalse(any(effect.startswith("1 worker ") for effect in verdict.effects))

    def test_imgu_missing_binary_refuses_format_before_allocating_buffers(self):
        case = "imgu-fw-no-binary"
        self.assertIn(case, vs.STREAM_CASES)
        verdict = self.imgu_receipt(case)
        self.assertIn("STREAM OK format=22", verdict.events)
        self.assertIn("1 worker imgu 1 fmt input refused", verdict.effects)
        self.assertFalse(any("reqbufs" in effect for effect in verdict.effects))

    def test_imgu_frame_sequences_start_at_one(self):
        pipe = records("imgu-pipe", [])
        report = next(e for e in vs.STREAM_CASES["imgu-pipe"].events if e.startswith("STREAM "))[len("STREAM "):]
        # The capture nodes count from 1; the pinned driver stamps no output-type buffer (ipu3.c:555-563), so
        # the input reads back sequence 0.
        self.assertIn(" in=0,0 out=1,2 vf=1,2 stat=1,2 ", report)
        imported = next(e for e in vs.STREAM_CASES["imgu-import"].events if e.startswith("STREAM "))[len("STREAM "):]
        self.assertIn(" in=0 out=1 vf=1 stat=1 ", imported)
        # Sequences that start at 0, in the records or in the report, fail the case.
        zero = swap(swap(pipe, "1 kernel imgu 1 frame 1 out=1 vf=1 stat=1", "1 kernel imgu 1 frame 0 out=0 vf=0 stat=0"),
                    "1 kernel imgu 1 frame 2 out=2 vf=2 stat=2", "1 kernel imgu 1 frame 1 out=1 vf=1 stat=1")
        with self.assertRaisesRegex(ValueError, "unexpected effect records"):
            self.imgu_receipt("imgu-pipe", zero)
        for wrong in (report.replace(" in=0,0 ", " in=1,2 "), report.replace(" in=0,0 ", " in=0,1 "),
                      report.replace(" out=1,2 ", " out=0,1 "),
                      report.replace(" vf=1,2 ", " vf=0,1 "), report.replace(" stat=1,2 ", " stat=0,1 "),
                      report.replace(" out=1,2 ", " out=1,1 ")):
            self.assertNotEqual(wrong, report)
            with self.assertRaisesRegex(ValueError, "unexpected receipt sequence", msg=wrong):
                self.imgu_receipt("imgu-pipe", pipe, wrong)
        self.imgu_receipt("imgu-pipe", pipe, report)

    def test_a_second_streamon_while_streaming_is_ebusy(self):
        # After the pipe starts, a STREAMON on pipe 0's input node, which has a buffer and a disabled link,
        # meets the device-wide streaming flag first: EBUSY (16), recorded between the start and the stop.
        good = records("imgu-pipe", [])
        busy = "1 worker imgu 0 streamon input busy"
        self.assertLess(good.index("1 worker imgu 1 start"), good.index(busy))
        self.assertLess(good.index(busy), good.index("1 worker imgu 1 stop"))
        report = next(e for e in vs.STREAM_CASES["imgu-pipe"].events if e.startswith("STREAM "))[len("STREAM "):]
        self.assertTrue(report.startswith("OK busy=16 "), report)
        self.imgu_receipt("imgu-pipe", good, report)
        # Without the record, or with it after the stop, the case fails.
        stop = "1 worker imgu 1 stop"
        for name, effects in (("missing", without(good, busy)), ("late", after(without(good, busy), stop, busy)),
                              ("waiting", swap(good, busy, "1 worker imgu 0 streamon input waiting 0"))):
            with self.assertRaisesRegex(ValueError, "unexpected effect records", msg=name):
                self.imgu_receipt("imgu-pipe", effects, report)
        # Without the field, or with any other result, the case fails.
        for wrong in (report.replace("busy=16 ", "", 1), report.replace("busy=16 ", "busy=0 ", 1),
                      report.replace("busy=16 ", "busy=22 ", 1), report.replace("busy=16 ", "busy=32 ", 1)):
            with self.assertRaisesRegex(ValueError, "unexpected receipt sequence", msg=wrong):
                self.imgu_receipt("imgu-pipe", good, wrong)
        # Only imgu-pipe is granted pipe 0's input node.
        self.assertEqual({name for name, c in vs.STREAM_CASES.items() if "ImgU pipe 0 input" in c.routes}, {"imgu-pipe"})

    def test_only_cio2_routes_get_the_cio2_media_device(self):
        # The supervisor compiled as the build compiles it, its main renamed: a case is granted the CIO2 media
        # device and LAB_MEDIA only when one of its routes is not an ImgU route.
        guard = subprocess.run(("pgrep", "-f", "(^|/)qemu-system-x86_64( |$)"), capture_output=True, text=True,
                               timeout=10)
        if guard.returncode != 1:
            self.skipTest(f"a virtual machine runs on this host (pgrep {guard.returncode}: {guard.stdout.split()}); "
                          "the supervisor harness is not compiled beside it")
        boot = rd.HERE.parent / "1379-lab-boot" / "guest"
        source = r"""
#include <cstdio>
#define main supervisor_main
#include "discovery_supervisor.cpp"
#undef main

int main()
{
    for (const auto &c : kStreamCases)
        std::printf("%s=%d\n", c.name, needs_cio2_media(c));
    return 0;
}
"""
        with tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as temp:
            path, cgroup, binary = Path(temp) / "harness.cpp", Path(temp) / "cgroup_device.o", Path(temp) / "harness"
            path.write_text(source)
            for command in (("gcc", "-std=c17", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", *uapi_flags(), "-c",
                             str(boot / "cgroup_device.c"), "-o", str(cgroup)),
                            ("g++", "-std=c++20", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", *uapi_flags(),
                             "-I", str(boot), "-I", str(rd.HERE / "guest"), "-I", str(rd.HERE / "lab"),
                             "-I", str(rd.HERE / "rgb-helper"), str(path), str(rd.HERE / "lab" / "lab_contract.cpp"),
                             str(rd.HERE / "rgb-helper" / "rgb_helper_sandbox.cpp"),
                             str(rd.HERE / "rgb-helper" / "rgb_helper_output.cpp"), str(cgroup), "-o", str(binary))):
                build = subprocess.run(command, capture_output=True, text=True, timeout=180)
                self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run((str(binary),), capture_output=True, text=True, timeout=10, env={"PATH": "/usr/bin"})
        self.assertEqual(run.returncode, 0, run.stderr)
        granted = dict(line.split("=") for line in run.stdout.split())
        self.assertEqual(set(granted), set(vs.STREAM_CASES))
        for name, c in vs.STREAM_CASES.items():
            want = any(route not in ("ImgU", "ImgU pipe 0 input") for route in c.routes)
            self.assertEqual(granted[name], "1" if want else "0", name)
        self.assertEqual(granted["imgu-pipe"], "0")
        self.assertEqual(granted["imgu-import"], "1")
        # The grant follows the predicate.
        supervisor = code_of((rd.HERE / "guest" / "discovery_supervisor.cpp").read_text())
        self.assertIn("if (needs_cio2_media(c))", supervisor)
        self.assertNotIn("paths = {cio2->path}", supervisor)

    def test_the_case_tables_agree(self):
        # The supervisor's kStreamCases and STREAM_CASES name the same cases, routes, faults and calibration.
        supervisor = (rd.HERE / "guest" / "discovery_supervisor.cpp").read_text()
        table = supervisor.split("const std::vector<StreamCase> kStreamCases = {", 1)[1].split("\n};\n", 1)[0]
        row = re.compile(r'\{"([a-z0-9-]+)", \{((?:"[^"]*"(?:, )?)*)\}, \{((?:"[^"]*"(?:, )?)*)\}, (true|false), '
                         r'(true|false)\},')
        rows = row.findall(table)
        self.assertEqual(len(rows), len([line for line in table.splitlines() if line.strip()]), table)
        names = lambda text: tuple(re.findall(r'"([^"]*)"', text))
        self.assertEqual({name: (names(routes), names(faults), calibrate == "true")
                          for name, routes, faults, calibrate, _ in rows},
                         {name: (c.routes, c.faults, c.calibrate) for name, c in vs.STREAM_CASES.items()})
        # The stop faults are rows of both tables, each with its one fault.
        stop_faults = {"halt-late": ("dma-halt-late",), "halt-never": ("dma-halt-never",),
                       "receiver-stuck": ("receiver-disable-stuck",), "sensor-start-fail": ("sensor-start-fail",),
                       "sensor-stop-fail": ("sensor-stop-fail",)}
        in_table = {name: names(faults) for name, _, faults, _, _ in rows}
        # The frame faults likewise, each with the frame number it names.
        frame_faults = {"frame-faults": ("frame-drop 2", "frame-short 5", "frame-stall 7"),
                        "frame-repeat": ("frame-repeat 2",)}
        for name, faults in {**stop_faults, **frame_faults}.items():
            self.assertEqual(in_table.get(name), faults, name)
            self.assertEqual((vs.STREAM_CASES[name].routes, vs.STREAM_CASES[name].faults), (("IR",), faults), name)
        # The strobe and optics cases: their faults, their calibration and the cutoff requests the supervisor
        # answers. Only the stop and the cases above lack calibration and cutoff.
        optics = {"strobe-idle-then-stream": ((), True, False), "strobe-left-armed": ((), True, True),
                  "cutoff-missing": (("cutoff-missing",), True, True), "detector-absent": (("detector-absent",), True, False),
                  "detector-uncalibrated": ((), False, False)}
        in_rows = {name: (names(faults), calibrate == "true", cutoff == "true") for name, _, faults, calibrate, cutoff in rows}
        for name, row in optics.items():
            self.assertEqual(in_rows.get(name), row, name)
            self.assertEqual((vs.STREAM_CASES[name].routes, vs.STREAM_CASES[name].faults, vs.STREAM_CASES[name].calibrate),
                             (("IR",),) + row[:2], name)
        self.assertEqual({name for name, row in in_rows.items() if row[1] or row[2]},
                         {name for name, row in optics.items() if row[1] or row[2]})
        # Only the missing-firmware probe ends at the supervisor without a worker.
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        for name in vs.STREAM_CASES:
            if name == "imgu-fw-absent":
                self.assertNotIn(f'name == "{name}"', worker)
                self.assertEqual(vs.expected_stream(name), ())
            else:
                self.assertIn(f'name == "{name}"', worker)
                self.assertTrue(vs.expected_stream(name), name)

    def test_the_shared_receipts_still_verify(self):
        artifacts = PROOF.parent
        if not (artifacts / "task-7" / "cases").is_dir():
            self.skipTest(f"no shared receipts at {artifacts / 'task-7'}: set BOOK2_LAB_PROOF to a proof beside them")
        # Stage A receipts do not report Stage B metadata. Replay them using the
        # unchanged Stage A check; fresh receipts still require the new fields.
        stage_a = "8acebff23853563f003d9b6834d4020da342b7a9"
        repo = rd.HERE.parents[2]
        lab = rd.HERE.relative_to(repo)
        paths = [lab / name for name in ("test_verify_stream.py", "verify_stream.py", "run_discovery.py",
                                         "contract/expected-stream.txt")]
        paths.append(lab.parent / "1379-lab-boot/run_guest.py")
        with tempfile.TemporaryDirectory() as temp:
            for path in paths:
                dest = Path(temp) / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(subprocess.check_output(("git", "-C", str(repo), "show", f"{stage_a}:{path}"),
                                                         timeout=15))
            run = subprocess.run(
                (sys.executable, "-B", "-m", "unittest", "test_verify_stream.StreamVerifierTests."
                 "test_the_shared_receipts_still_verify"),
                cwd=Path(temp) / lab, capture_output=True, text=True, timeout=45,
                env={**os.environ, "BOOK2_LAB_PROOF": str(PROOF.resolve())})
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertNotIn("skipped", run.stderr)

    def test_a_task_receipt_with_a_saved_line_altered_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp) / "stream-ir"
            receipt.mkdir()
            (receipt / "serial.log").write_text(stream_ir())
            verdict = vs.check_stream(stream_ir(), NONCE, "stream-ir", 0)
            saved = [f"{NONCE} stream-ir"] + list(verdict.events + verdict.effects)
            for lines in (saved, saved[:1] + [rd.judged_by()] + saved[1:]):
                (receipt / "verified.txt").write_text("\n".join(lines) + "\n")
                reverify_task_receipt(receipt)
            differs = "differs from its verified.txt"
            for name, lines, message in (
                    ("an event altered", saved[:2] + ["PID2"] + saved[3:], differs),
                    ("a record dropped", saved[:-1], differs),
                    ("a record added", saved + [saved[-1]], differs),
                    ("two records swapped", saved[:-2] + [saved[-1], saved[-2]], differs),
                    ("a judged-by line later in the body", saved[:3] + [rd.judged_by()] + saved[3:], differs),
                    ("a line before the nonce", ["development run of stream-ir: not evidence"] + saved,
                     "does not open with the nonce line")):
                (receipt / "verified.txt").write_text("\n".join(lines) + "\n")
                with self.assertRaisesRegex(ValueError, message, msg=name):
                    reverify_task_receipt(receipt)


def other_digest(line):
    """LINE with its last digest changed in its last digit."""
    return line[:-1] + ("0" if line[-1] != "0" else "1")


class ProofTests(unittest.TestCase):
    """The re-verification of a proof directory, on receipts made here. These proofs hold two stream cases, so
    they require no discovery case."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.proof = Path(temp.name)

    def verify(self, **options):
        reverify_proof(self.proof, **{"required": (), **options})

    def receipt(self, round_, case, judges, nonce=NONCE):
        if case in rd.RGB_CASES:
            spec = rd.RGB_CASES[case]
            prefix = f"{rd.PROTOCOL} {nonce} "
            events = list(rd.PREFIX) + ["VBLANK 63591", "RESERVED"] + [f"FAULT_ARMED {f}" for f in spec.faults]
            for n in range(1, spec.launches + 1):
                hl = (f"HELPER launch={n} exited 0 stages=1,2,3 stop=0 frames=4 seq=0,1,2,3 digest={'a' * 64}"
                      if spec.launcher_exit == 0 else
                      f"HELPER launch={n} exited {spec.launcher_exit} stages=1,2,3 stop=none frames=0 seq=- digest=-")
                events += [
                    f"HOME_BOUND {n}",
                    "LAUNCHER_FDS 0,1,2,3",
                    hl,
                    "GUARD discovery admit",
                    f"BOUND_CHECK {n} home=empty verdict=same",
                    f"PORTS 0 sensor={spec.front_port} receiver=0 backend=0",
                    *(f"PORTS {p} sensor=off receiver=0 backend=0" for p in range(1, 4)),
                    f"RGB_PHASE {spec.outcomes[n - 1]}",
                    f"LAUNCHER_EXITED {spec.launcher_exit}",
                ]
            recs = _rgb_case_records(case)
            header = ["[    0.000000] Linux version 7.3.5 (guest)"]
            if case == "rgb-front-halt-never":
                header.append("[   22.630175] ipu3-cio2 book2-lab-cio2.1: DMA 0 can not be halted")
            text = "\n".join(
                header
                + [prefix + e for e in events]
                + [prefix + f"EFFECT {i} 1 {rec}" for i, rec in enumerate(recs, 1)]
                + [prefix + f"EFFECTS_END {len(recs)} dropped=0"]
            ) + "\n"
            verdict = rd.check_rgb(text, nonce, case, 0)
        else:
            serials = {"stream-ir": lambda: stream_ir(nonce=nonce),
                       "stream-front": lambda: serial("stream-front", records(
                           "stream-front", frames(port=0, size=lambda seq: 6469632)), nonce=nonce)}
            text = serials[case]()
            verdict = vs.check_stream(text, nonce, case, 0)
        directory = self.proof / round_ / case
        directory.mkdir(parents=True)
        (directory / "serial.log").write_text(text)
        lines = [f"{nonce} {case}"] + ([judges] if judges else []) + list(verdict.events + verdict.effects)
        (directory / "verified.txt").write_text("\n".join(lines) + "\n")
        return directory

    def proof_of(self, judges, other=None, second=None):
        """Two rounds of stream-ir and stream-front judged by JUDGES; stream-front by OTHER if given, and every
        receipt of round 2 by SECOND if given."""
        for round_ in ("round1", "round2"):
            first = judges if second is None or round_ == "round1" else second
            self.receipt(round_, "stream-ir", first)
            self.receipt(round_, "stream-front", first if other is None else other)

    def clear(self):
        for round_ in ("round1", "round2"):
            shutil.rmtree(self.proof / round_)

    def test_receipts_with_or_without_the_judges_line_verify(self):
        self.proof_of(None)
        self.verify()
        # A proof without the line has nothing to compare with the current files.
        self.verify(current=True)
        self.clear()
        self.proof_of(rd.judged_by())
        self.verify(current=True)

    def archive(self):
        """Writes the proof's SHA256SUMS as the plan's procedure does: sha256sum output with relative paths."""
        lines = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(self.proof)}"
                 for path in sorted(self.proof.rglob("*")) if path.is_file()]
        (self.proof / "SHA256SUMS").write_text("\n".join(lines) + "\n")

    def rewrite_judges(self, receipt, line):
        path = self.proof / receipt / "verified.txt"
        lines = path.read_text().splitlines()
        path.write_text("\n".join([lines[0], line] + lines[2:]) + "\n")

    def test_current_compares_judges_by_digest_not_by_text(self):
        line = rd.judged_by()
        reordered = "judged-by " + " ".join(reversed(line.split(" ")[1:]))
        self.assertNotEqual(reordered, line)
        self.assertEqual(rd.parse_judged_by(reordered), rd.parse_judged_by(line))
        self.proof_of(reordered)
        self.verify(current=True)
        self.clear()
        self.proof_of(other_digest(reordered))
        with self.assertRaisesRegex(ValueError, "current files"):
            self.verify(current=True)

    def test_an_archived_receipt_changed_after_the_archive_fails(self):
        # The pairs reordered: the receipt still re-verifies and still names the same digests, so only the
        # archive shows the change.
        line = rd.judged_by()
        reordered = "judged-by " + " ".join(reversed(line.split(" ")[1:]))
        for current in (False, True):
            self.proof_of(line)
            self.archive()
            self.verify(current=current)
            self.rewrite_judges("round2/stream-ir", reordered)
            with self.assertRaisesRegex(ValueError, r"round2/stream-ir/verified\.txt does not match the proof's "
                                                    "SHA256SUMS", msg=current):
                self.verify(current=current)
            self.clear()
            (self.proof / "SHA256SUMS").unlink()
        # A receipt file the archive does not list fails too.
        self.proof_of(line)
        self.archive()
        sums = self.proof / "SHA256SUMS"
        sums.write_text("".join(l for l in sums.read_text().splitlines(keepends=True)
                                if not l.endswith("./round1/stream-front/serial.log\n")))
        with self.assertRaisesRegex(ValueError, r"round1/stream-front/serial\.log is not listed in the proof's "
                                                "SHA256SUMS"):
            self.verify()

    def test_an_archive_missing_what_its_sums_list_fails(self):
        # The archive is held both ways: a receipt file its SHA256SUMS lists must be on disk. A proof that lost
        # a whole round, or one file, fails; so does a SHA256SUMS that lists a path twice.
        line = rd.judged_by()
        self.proof_of(line)
        self.archive()
        self.verify()
        shutil.rmtree(self.proof / "round2")
        with self.assertRaisesRegex(ValueError, r"round2/stream-front/serial\.log is listed in the proof's "
                                                "SHA256SUMS but missing"):
            self.verify()
        shutil.rmtree(self.proof / "round1")
        (self.proof / "SHA256SUMS").unlink()
        self.proof_of(line)
        self.archive()
        (self.proof / "round1" / "stream-ir" / "verified.txt").unlink()
        with self.assertRaisesRegex(ValueError, r"round1/stream-ir/verified\.txt is listed in the proof's "
                                                "SHA256SUMS but missing"):
            self.verify()
        self.clear()
        self.proof_of(line)
        self.archive()
        sums = self.proof / "SHA256SUMS"
        twice = next(l for l in sums.read_text().splitlines(keepends=True) if l.endswith("./round1/stream-ir/serial.log\n"))
        sums.write_text(sums.read_text() + twice)
        with self.assertRaisesRegex(ValueError, r"round1/stream-ir/serial\.log is listed twice"):
            self.verify()

    def test_a_proof_without_an_archive_verifies_as_before(self):
        line = rd.judged_by()
        reordered = "judged-by " + " ".join(reversed(line.split(" ")[1:]))
        self.proof_of(line)
        self.rewrite_judges("round2/stream-ir", reordered)
        self.assertFalse((self.proof / "SHA256SUMS").exists())
        self.verify()
        self.verify(current=True)

    def test_a_round_judged_by_two_sets_of_files_fails(self):
        self.proof_of(rd.judged_by(), other_digest(rd.judged_by()))
        with self.assertRaisesRegex(ValueError, "judged by"):
            self.verify()

    def test_a_round_with_one_receipt_unnamed_fails(self):
        self.proof_of(rd.judged_by(), "")
        with self.assertRaisesRegex(ValueError, "judged by"):
            self.verify()

    def test_two_rounds_judged_by_different_files_fail(self):
        self.proof_of(rd.judged_by(), second=other_digest(rd.judged_by()))
        with self.assertRaisesRegex(ValueError, "rounds were judged by different files"):
            self.verify()
        self.clear()
        self.proof_of(rd.judged_by(), second="")
        with self.assertRaisesRegex(ValueError, "rounds were judged by different files"):
            self.verify()

    def test_other_judges_than_the_current_files_fail_only_when_asked(self):
        self.proof_of(other_digest(rd.judged_by()))
        self.verify()
        with self.assertRaisesRegex(ValueError, "current files"):
            self.verify(current=True)

    def test_a_receipt_naming_other_files_is_reported_as_such(self):
        line = rd.judged_by()
        for named, message in ((line.rsplit(" ", 1)[0], "names a subset of the judging files"),
                               (line + " contract/other.txt=" + "0" * 64, "names a superset of the judging files"),
                               (line.rsplit(" ", 1)[0] + " contract/other.txt=" + "0" * 64,
                                "names other judging files")):
            self.proof_of(named)
            with self.assertRaisesRegex(ValueError, message, msg=message):
                self.verify()
            self.clear()

    def test_a_verdict_other_than_its_verified_txt_fails(self):
        self.proof_of(None)
        path = self.proof / "round2" / "stream-ir" / "verified.txt"
        lines = path.read_text().splitlines()
        for name, changed in (("a record dropped", lines[:-1]), ("two records exchanged", lines[:-2] + lines[:-3:-1]),
                              ("another nonce", ["f" * 32 + " stream-ir"] + lines[1:]),
                              ("another case", [lines[0].replace("stream-ir", "stream-front")] + lines[1:]),
                              ("a development stamp first", ["development run of stream-ir: not evidence"] + lines)):
            path.write_text("\n".join(changed) + "\n")
            with self.assertRaises(ValueError, msg=name):
                self.verify()
        path.write_text("\n".join(lines) + "\n")
        self.verify()

    def test_rounds_of_other_cases_fail(self):
        self.proof_of(None)
        shutil.rmtree(self.proof / "round2" / "stream-front")
        with self.assertRaisesRegex(ValueError, "cases"):
            self.verify()

    def test_a_round_without_a_required_case_fails(self):
        self.proof_of(None)
        self.verify(required=("stream-ir", "stream-front"))
        with self.assertRaisesRegex(ValueError, "lacks the cases topology"):
            self.verify(required=("stream-ir", "topology"))
        # By default every case of the runner's discovery table is required.
        with self.assertRaisesRegex(ValueError, "lacks the cases"):
            reverify_proof(self.proof)

    def test_a_round_of_another_count_fails(self):
        self.proof_of(None)
        self.verify(count=2)
        for count in (1, 3):
            with self.assertRaisesRegex(ValueError, f"2 receipts, not {count}"):
                self.verify(count=count)

    def test_no_round_fails(self):
        with self.assertRaisesRegex(ValueError, "round"):
            self.verify()

    def test_one_round_fails(self):
        # The design runs each case twice, in two rounds: a single round fails before its receipts are
        # replayed, with or without an archive, and whatever count is asked.
        for archived in (False, True):
            for judges in (None, rd.judged_by()):
                self.receipt("round1", "stream-ir", judges)
                self.receipt("round1", "stream-front", judges)
                if archived:
                    self.archive()
                for options in ({}, {"count": 2}, {"current": True}):
                    with self.assertRaisesRegex(ValueError, "1 round directory, not at least 2",
                                                msg=(archived, judges, options)):
                        self.verify(**options)
                shutil.rmtree(self.proof / "round1")
                (self.proof / "SHA256SUMS").unlink(missing_ok=True)
        # Two rounds, manifest-free or archived, verify as before.
        self.proof_of(None)
        self.verify(count=2)
        self.archive()
        self.verify(count=2)

    def test_an_absent_proof_skips_only_on_the_default_path(self):
        absent = self.proof / "absent"
        with self.assertRaises(unittest.SkipTest):
            proof_or_skip(self, absent, explicit=False)
        with self.assertRaisesRegex(self.failureException, "BOOK2_LAB_PROOF names"):
            proof_or_skip(self, absent, explicit=True)
        self.assertEqual(proof_or_skip(self, self.proof, explicit=True), self.proof)

    def test_rgb_receipts_reverify_in_a_proof_and_tampering_fails(self):
        line = rd.judged_by()
        for round_ in ("round1", "round2"):
            self.receipt(round_, "stream-ir", line)
            self.receipt(round_, "rgb-burst", line)
        self.archive()
        self.verify(current=True, required=("stream-ir", "rgb-burst"), count=2)
        # Tampering an RGB receipt or its serial log fails re-verification or archive check.
        serial_path = self.proof / "round1" / "rgb-burst" / "serial.log"
        original_serial = serial_path.read_text()
        serial_path.write_text(original_serial + f"{rd.PROTOCOL} {NONCE} AUDIT stray\n")
        with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
            self.verify(current=True, required=("stream-ir", "rgb-burst"), count=2)
        serial_path.write_text(original_serial)
        (self.proof / "SHA256SUMS").unlink()
        verified_path = self.proof / "round2" / "rgb-burst" / "verified.txt"
        verified_path.write_text(verified_path.read_text().replace("RGB_PHASE released", "RGB_PHASE refused-released"))
        with self.assertRaisesRegex(ValueError, "differs from its verified.txt"):
            self.verify(current=True, required=("stream-ir", "rgb-burst"), count=2)

    def test_check_archive_enforces_all_listed_files_normalized_duplicates_and_optional_logs(self):
        line = rd.judged_by()
        self.proof_of(line)
        (self.proof / "build.sha256").write_text("0" * 64 + "  bzImage\n")
        for round_ in ("round1", "round2"):
            (self.proof / round_ / "stream-ir" / "qemu.log").write_text("")
            (self.proof / round_ / "stream-ir" / "invocation.txt").write_text("QEMU emulator version 11.1.4\n")
        self.archive()
        self.verify()
        # Any listed file (even outside round*) missing from disk fails two-way check_archive.
        (self.proof / "build.sha256").unlink()
        with self.assertRaisesRegex(ValueError, r"build\.sha256 is listed in the proof's SHA256SUMS but missing"):
            self.verify()
        (self.proof / "build.sha256").write_text("0" * 64 + "  bzImage\n")
        # Normalized duplicate entry (round1//stream-ir/serial.log vs ./round1/stream-ir/serial.log) fails.
        sums = self.proof / "SHA256SUMS"
        original_sums = sums.read_text()
        dup = next(l for l in original_sums.splitlines() if l.endswith("./round1/stream-ir/serial.log"))
        sums.write_text(original_sums + dup.replace("./round1/", "round1//") + "\n")
        with self.assertRaisesRegex(ValueError, r"round1/stream-ir/serial\.log is listed twice"):
            self.verify()
        # Removing qemu.log from SHA256SUMS while it sits in the receipt directory fails.
        sums.write_text("".join(l for l in original_sums.splitlines(keepends=True)
                                if not l.endswith("./round1/stream-ir/qemu.log\n")))
        with self.assertRaisesRegex(ValueError, r"round1/stream-ir/qemu\.log is not listed"):
            self.verify()
        # Modifying invocation.txt after archiving fails.
        sums.write_text(original_sums)
        (self.proof / "round2" / "stream-ir" / "invocation.txt").write_text("tampered\n")
        with self.assertRaisesRegex(ValueError, r"round2/stream-ir/invocation\.txt does not match"):
            self.verify()

    def test_the_proof_receipts_still_verify(self):
        # Every receipt of every round of the proof under PROOF, through the runner's two calls, equals its
        # verified.txt; each round holds every discovery case, and BOOK2_LAB_PROOF_CASES receipts when it is
        # set. With BOOK2_LAB_PROOF_CURRENT set, receipts that name their judging files must name this
        # checkout's. The proof's boot/ receipts, of the boot guest's cases, are not read here.
        proof = proof_or_skip(self, PROOF, explicit=PROOF_EXPLICIT)
        count = os.environ.get("BOOK2_LAB_PROOF_CASES")
        reverify_proof(proof, current=bool(os.environ.get("BOOK2_LAB_PROOF_CURRENT")),
                       count=int(count) if count else None)


# Compiles the worker into a host harness whose ioctl hands out FRAME_SYNC events, and runs its event
# drain and report: the real code of both drains, with no guest.
HARNESS = r"""
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <deque>
#define ioctl fake_ioctl
#define main stream_worker_main
#include "stream_worker.cpp"
#undef main
#undef ioctl

static std::deque<unsigned> pending;

extern "C" int fake_ioctl(int, unsigned long request, ...) noexcept
{
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (request != VIDIOC_DQEVENT) {
        errno = ENOTTY;
        return -1;
    }
    if (pending.empty()) {
        errno = ENOENT;
        return -1;
    }
    v4l2_event *ev = static_cast<v4l2_event *>(arg);
    *ev = {};
    ev->type = V4L2_EVENT_FRAME_SYNC;
    ev->u.frame_sync.frame_sequence = pending.front();
    pending.pop_front();
    return 0;
}

// Each argument is one drain: a comma-separated list of the sequences pending at that drain.
int main(int argc, char **argv)
{
    Route r;
    Capture c(static_cast<unsigned>(std::atoi(argv[1])));
    for (int i = 2; i < argc; i++) {
        char *p = argv[i];
        while (*p) {
            pending.push_back(static_cast<unsigned>(std::strtoul(p, &p, 10)));
            if (*p == ',')
                p++;
        }
        drain_events(r, c);
    }
    std::printf("%s\n", summary(c).c_str());
    return 0;
}
"""


class StreamWorkerTests(unittest.TestCase):
    def harness(self, last, *drains):
        # The host is shared with a workstream that runs virtual machines: nothing compiles beside one.
        guard = subprocess.run(("pgrep", "-f", "(^|/)qemu-system-x86_64( |$)"), capture_output=True, text=True,
                               timeout=10)
        if guard.returncode != 1:
            self.skipTest(f"a virtual machine runs on this host (pgrep {guard.returncode}: {guard.stdout.split()}); "
                          "the worker harness is not compiled beside it")
        with tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as temp:
            source, binary = Path(temp) / "harness.cpp", Path(temp) / "harness"
            source.write_text(HARNESS)
            build = subprocess.run(
                ("g++", "-std=c++20", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-O1", *uapi_flags(),
                 "-I", str(rd.HERE / "guest"), "-I", str(rd.HERE / "lab"), str(source), "-o", str(binary)),
                capture_output=True, text=True, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run((str(binary), str(last), *drains), capture_output=True, text=True, timeout=10,
                                 env={"PATH": os.environ.get("PATH", "/usr/bin")})
            self.assertEqual(run.returncode, 0, run.stderr)
            return re.search(r"sync=(\S+)", run.stdout)[1]

    def test_stream_ir_ignores_an_event_after_frame_5(self):
        # The drain inside a dequeue reads 6 with the rest, then the final drain reads it alone.
        self.assertEqual(self.harness(5, "0,1,2,3,4,5,6"), "0-5")
        self.assertEqual(self.harness(5, "0,1,2", "3,4,5", "6"), "0-5")
        self.assertEqual(self.harness(5, "0,1,2,3,4", "6"), "0-4")

    def test_empty_entry_ignores_an_event_after_frame_4(self):
        self.assertEqual(self.harness(4, "0,1,2,3,4,5"), "0-4")
        self.assertEqual(self.harness(4, "0,1", "2,3,4", "5"), "0-4")

    def test_a_copied_buffer_keeps_its_own_plane(self):
        # QBUF and DQBUF through the worker's buffer helpers, built so that every return copies
        # (-fno-elide-constructors) and with the address sanitizer, which reports a plane pointer left at a
        # copied-from object. A fake ioctl reads the queued plane and writes the dequeued one.
        source = r"""
#include <cstdarg>
#include <cstdio>
#define ioctl fake_ioctl
#define main stream_worker_main
#include "stream_worker.cpp"
#undef main
#undef ioctl

static unsigned queued = 0;

extern "C" int fake_ioctl(int, unsigned long request, ...) noexcept
{
    va_list ap;
    va_start(ap, request);
    v4l2_buffer *b = static_cast<v4l2_buffer *>(va_arg(ap, void *));
    va_end(ap);
    if (request == VIDIOC_QBUF) {
        queued = b->m.planes[0].bytesused;
        return 0;
    }
    if (request == VIDIOC_DQBUF) {
        b->m.planes[0].bytesused = 4242;
        b->sequence = 1;
        b->flags = V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC;
        b->timestamp.tv_sec = 1;
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

int main()
{
    queue(3, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, 0, 777);
    const Buffer d = dequeue_imgu(3, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE);
    std::printf("%u %u\n", queued, d.bytesused());
    return 0;
}
"""
        out = run_worker_harness(self, source, ("-fno-elide-constructors", "-fsanitize=address", "-g"),
                                 {"ASAN_OPTIONS": "detect_stack_use_after_return=1:detect_leaks=0"})
        self.assertEqual(out.split(), ["777", "4242"])

    def test_imgu_import_exports_only_a_full_front_frame(self):
        # Before EXPBUF the dequeued front buffer must carry the front format's whole size, as well as its
        # sequence and words, so the import proves the CIO2 returned a full frame.
        worker = code_of((rd.HERE / "guest" / "stream_worker.cpp").read_text())
        body = worker.split("std::string imgu_import()", 1)[1].split("\n}\n", 1)[0]
        check = body.index("c.bytes != std::set<unsigned> {kFront.sizeimage}")
        self.assertLess(check, body.index("VIDIOC_EXPBUF"))

    def test_imgu_output_is_judged_against_the_input_as_submitted(self):
        # A fake ImgU that changes an input word when the input is queued and then transforms the changed
        # input: both capture frames match the changed input, so only a copy taken before QBUF tells. An
        # unchanged input still passes.
        source = r"""
#include <cstdarg>
#include <cstdio>
#define ioctl fake_ioctl
#define main stream_worker_main
#include "stream_worker.cpp"
#undef main
#undef ioctl

static uint8_t input[4096], out_map[kImguSize], vf_map[kImguSize], stats[125664];
static bool alter = false;
static unsigned captures = 0;

static void transform(uint8_t *frame)
{
    const size_t y = static_cast<size_t>(kImguLine) * kImguHeight;
    for (size_t o = 0; o < kImguSize; o += 8) {
        const uint64_t w = o < y ? (o + 8 <= sizeof(input) ? word(input, o) : 0) ^ (o >> 3) : 0x8080808080808080ULL;
        for (unsigned b = 0; b < 8; b++)
            frame[o + b] = static_cast<uint8_t>(w >> (8 * b));
    }
}

extern "C" int fake_ioctl(int, unsigned long request, ...) noexcept
{
    va_list ap;
    va_start(ap, request);
    v4l2_buffer *b = static_cast<v4l2_buffer *>(va_arg(ap, void *));
    va_end(ap);
    if (request == VIDIOC_QBUF) {
        if (b->type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE && alter)
            input[64] ^= 1;
        return 0;
    }
    if (request != VIDIOC_DQBUF) {
        errno = ENOTTY;
        return -1;
    }
    b->index = 0;
    if (b->type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE) {
        b->m.planes[0].bytesused = sizeof(input);
        return 0;
    }
    b->sequence = 1;
    b->flags = V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC;
    b->timestamp.tv_sec = 1;
    if (b->type == V4L2_BUF_TYPE_META_CAPTURE) {
        b->bytesused = sizeof(stats);
        return 0;
    }
    transform(captures++ % 2 ? vf_map : out_map);
    b->m.planes[0].bytesused = kImguSize;
    return 0;
}

int main()
{
    for (size_t i = 0; i < sizeof(input); i++)
        input[i] = static_cast<uint8_t>(i * 7);
    for (size_t i = 0; i < 86400; i += 8)
        std::memset(stats + i, 64, 4);
    std::memset(stats + 94592, 100, 512);
    stats[125536] = 1;
    const Imgu g;
    const uint8_t *const maps[3] = {out_map, vf_map, stats};
    for (int variant : {0, 1, 2}) {
        alter = variant == 2;
        stats[125536] = variant == 1 ? 0 : 1;
        ImguFrames f;
        try {
            imgu_frame(g, f, 0, maps, sizeof(stats), input, sizeof(input), sizeof(input), -1);
            std::printf("words=%d\n", f.words);
        } catch (const Failure &e) {
            std::printf("%s=%d\n", e.step.c_str(), e.err);
        }
    }
    return 0;
}
"""
        self.assertEqual(run_worker_harness(self, source).split(), ["words=1", "imgu-stats=22", "imgu-input=22"])

    def test_words_ok_checks_every_word(self):
        # The worker's frame check on a synthetic frame of frame number 3, 64 words: whole, with one middle
        # word changed, with the last word changed, and of another frame number.
        words = r"""
#include <cerrno>
#include <cstdio>
#define main stream_worker_main
#include "stream_worker.cpp"
#undef main

int main()
{
    std::vector<uint8_t> f(512);
    auto put = [&](size_t i, uint64_t w) {
        for (unsigned b = 0; b < 8; b++)
            f[8 * i + b] = static_cast<uint8_t>(w >> (8 * b));
    };
    for (size_t i = 0; i < 64; i++)
        put(i, 3ULL << 40 | ((i * 0x9e3779b97f4a7c15ULL) & kLow));
    const bool whole = whole_words(f.data(), f.size(), 3), other = whole_words(f.data(), f.size(), 4);
    put(31, 0);
    const bool middle = whole_words(f.data(), f.size(), 3);
    put(31, 3ULL << 40 | ((31 * 0x9e3779b97f4a7c15ULL) & kLow));
    put(63, 0);
    const bool last = whole_words(f.data(), f.size(), 3);
    std::printf("%d %d %d %d\n", whole, middle, last, other);
    return 0;
}
"""
        self.assertEqual(run_worker_harness(self, words).split(), ["1", "0", "0", "0"])
        # The dequeue's words= takes that check of every word.
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        self.assertIn("whole_words(frame, used, s)", worker)

    def test_the_capture_allowlist_names_only_requests_the_worker_sends(self):
        # The table's entries, not its comments; VIDIOC_S_EXT_CTRLS is also in the discovery list, which the
        # filter matches first.
        header = (rd.HERE / "lab" / "stream_requests.h").read_text()
        table = code_of(header).split("kCaptureRequests[] = {", 1)[1].split("};")[0]
        listed = re.findall(r"\{(VIDIOC_[A-Z_]+), RequestClass::", table)
        self.assertEqual(len(listed), len(re.findall(r"\{", table)), table)
        self.assertIn("VIDIOC_EXPBUF", listed)
        # A request the worker names only in a comment or a string is not one it sends.
        self.assertFalse(uses("// VIDIOC_EXPBUF\nint x = 0; /* VIDIOC_DQBUF */ f(\"VIDIOC_QBUF\");", "VIDIOC_EXPBUF"))
        self.assertFalse(uses('f("a // b"); // VIDIOC_QBUF', "VIDIOC_QBUF"))
        self.assertTrue(uses("must(fd, VIDIOC_EXPBUF, &eb);", "VIDIOC_EXPBUF"))
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        for name in listed:
            if name != "VIDIOC_S_EXT_CTRLS":
                self.assertTrue(uses(worker, name), name)

    def test_only_capture_buffers_are_stamped(self):
        # The pinned driver stamps a capture buffer and leaves an output-type buffer's sequence and timestamp
        # at 0 (ipu3.c:555-563; videobuf2-v4l2.c:152 copies no timestamp for a monotonic queue). The worker
        # requires exactly that of each buffer it dequeues.
        source = r"""
#include <cstdio>
#define main stream_worker_main
#include "stream_worker.cpp"
#undef main

int main()
{
    for (uint32_t type : {V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, V4L2_BUF_TYPE_META_OUTPUT,
                          V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4L2_BUF_TYPE_META_CAPTURE}) {
        v4l2_buffer b {};
        b.type = type;
        b.flags = V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC;
        const bool none = stamped_as_pinned(b);
        b.sequence = 1;
        b.timestamp.tv_usec = 5;
        const bool stamped = stamped_as_pinned(b);
        b.flags = V4L2_BUF_FLAG_TIMESTAMP_COPY;
        const bool copied = stamped_as_pinned(b);
        std::printf("%d%d%d ", none, stamped, copied);
    }
    std::printf("\n");
    return 0;
}
"""
        self.assertEqual(run_worker_harness(self, source).split(), ["100", "100", "010", "010"])
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        self.assertIn("if (!stamped_as_pinned(buf.b))", worker)

    def test_capture_timestamps_do_not_decrease(self):
        # Each capture node's timestamps, frame after frame: equal or later passes, earlier fails.
        source = r"""
#include <cstdio>
#define main stream_worker_main
#include "stream_worker.cpp"
#undef main

int main()
{
    uint64_t last = 0;
    timeval t {5, 10};
    const bool first = not_before(last, t);
    const bool same = not_before(last, t);
    t.tv_usec = 9;
    const bool earlier = not_before(last, t);
    t = {6, 0};
    const bool later = not_before(last, t);
    std::printf("%d %d %d %d\n", first, same, earlier, later);
    return 0;
}
"""
        self.assertEqual(run_worker_harness(self, source).split(), ["1", "1", "0", "1"])
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        for node in ("out", "vf", "stat"):
            self.assertIn(f"not_before(f.last_{node}, {node}.b.timestamp)", code_of(worker), node)

    def test_a_reported_streamon_is_measured(self):
        # A report's streamon= field is the result STREAMON gave, never a literal that a failure would
        # have to throw before reaching.
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        values, literal = report_values(worker, "streamon")
        self.assertFalse(literal)
        # Also count the measured input-node result in the two ImgU start-failure cases.
        self.assertEqual(len(values), 3, values)
        for value in values:
            self.assertNotRegex(value.strip(), r"^-?[0-9]+$", value)
        # The check itself: a literal fails, under either form, and a measured value passes under any name.
        self.assertTrue(report_values('"OK code=1 streamon=0 " + x', "streamon")[1])
        self.assertEqual(report_values('" streamon=" + std::to_string(0)', "streamon")[0], ["0"])
        for name in ("started", "streamon(r)", "result"):
            self.assertEqual(report_values(f'" streamon=" + std::to_string({name})', "streamon"), ([name], False))

    def test_each_case_bounds_its_events(self):
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        functions = dict(re.findall(r"\n(?:std::string|int|void) ([a-z_]+)\([^)]*\)\n\{\n(.*?)\n\}\n", worker, re.S))
        cases = {name: functions[name] for name in ("stream_ir", "empty_entry", "stream_front", "link_validate")}
        self.assertIn("Capture c(5);", cases["stream_ir"])
        self.assertIn("Capture c(4);", cases["empty_entry"])
        self.assertIn("Capture c(5);", cases["stream_front"])
        self.assertIn("Capture c(5);", cases["link_validate"])
        # Every drain, in a dequeue and after a case's last, adds to the one capture of its case:
        # each case builds one Capture, and every call passes the route and that capture on.
        calls = re.findall(r"drain_events\([^)]*\)", worker)
        self.assertGreaterEqual(len(calls), 1 + len(cases) + 1)
        self.assertEqual(set(calls), {"drain_events(const Route &r, Capture &c)", "drain_events(r, c)"})
        users = {name for name, body in functions.items() if "drain_events(r, c)" in body or "dequeue(r, c)" in body}
        self.assertTrue(set(cases) <= users, users)
        for name in users - {"dequeue"}:
            self.assertEqual(len(re.findall(r"Capture c\([0-9]+\);", functions[name])), 1, name)
        self.assertEqual(re.findall(r"Capture [a-z_]+[({;]", worker), ["Capture c("] * len(users - {"dequeue"}))


def _rgb_prefix(discovery_only=False):
    sup = [
        "supervisor open ov5693_2-0036",
        "supervisor ctrl ov5693_2-0036 0x9e0901=63591",
        "supervisor release ov5693_2-0036",
        "supervisor control canary",
    ]
    discovery = [
        "helper open ipu3-imgu_1",
        "helper open ipu3-imgu_1_input",
        "helper open ipu3-imgu_1_output",
        "helper open ipu3-imgu_1_viewfinder",
        "helper open ipu3-imgu_1_parameters",
        "helper open ipu3-imgu_1_3a_stat",
        "helper open ov5693_2-0036",
        "helper ctrl ov5693_2-0036 0x980915=0",
        "helper ctrl ov5693_2-0036 0x980914=0",
        "helper ctrl ov5693_2-0036 0x9f0903=0",
        "helper link ov5693_2-0036:0 ipu3-csi2_0:0 0x1",
        "helper open ipu3-csi2_0",
        "helper open ipu3-cio2_0",
        "helper ctrl ov5693_2-0036 0x980915=0",
        "helper ctrl ov5693_2-0036 0x980914=0",
        "helper fmt ov5693_2-0036 0 active 0x3007 2592x1944",
        "helper ctrl ov5693_2-0036 0x980915=0",
        "helper ctrl ov5693_2-0036 0x980914=0",
        "helper fmt ov5693_2-0036 0 active 0x3007 2592x1944",
    ]
    return discovery if discovery_only else sup + discovery


def _rgb_releases():
    return [
        "helper release ipu3-cio2_0",
        "helper release ipu3-csi2_0",
        "helper release ov5693_2-0036",
        "helper release ipu3-imgu_1_3a_stat",
        "helper release ipu3-imgu_1_viewfinder",
        "helper release ipu3-imgu_1_output",
        "helper release ipu3-imgu_1_parameters",
        "helper release ipu3-imgu_1_input",
        "helper release ipu3-imgu_1",
    ]


def _rgb_configure_prefix():
    return [
        "helper imgu 1 enable input 1",
        "helper link ipu3-imgu_1_input:0 ipu3-imgu_1:0 0x1",
        "helper imgu 1 enable viewfinder 1",
        "helper link ipu3-imgu_1:3 ipu3-imgu_1_viewfinder:0 0x1",
        "helper imgu 1 enable parameters 1",
        "helper link ipu3-imgu_1_parameters:0 ipu3-imgu_1:1 0x1",
        "helper imgu 1 enable 3a_stat 1",
        "helper link ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x1",
        "helper ctrl ov5693_2-0036 0x980915=0",
        "helper ctrl ov5693_2-0036 0x980914=0",
        "helper fmt ov5693_2-0036 0 active 0x3007 2592x1944",
        "helper fmt ipu3-csi2_0 0 active 0x3007 2592x1944",
        "helper fmt ipu3-cio2_0 video 0x62337069 2592x1944 3328 6469632",
    ]


def _rgb_configure_rest():
    return [
        "helper fmt ipu3-imgu_1_input video 0x62337069 2592x1944 3328 6469632",
        "helper sel ipu3-imgu_1 0 0x0 0,0,2592x1944",
        "helper sel ipu3-imgu_1 0 0x100 0,0,1296x972",
        "helper fmt ipu3-imgu_1 0 active 0x1 1280x960",
        "helper fmt ipu3-imgu_1 1 active 0x1 2592x1944",
        "helper fmt ipu3-imgu_1 4 active 0x1 2592x1944",
        "helper fmt ipu3-imgu_1 2 active 0x1 1280x960",
        "helper fmt ipu3-imgu_1_output video 0x3231564e 1280x960 1280 1843200",
        "helper fmt ipu3-imgu_1 3 active 0x1 1280x960",
        "helper fmt ipu3-imgu_1_viewfinder video 0x3231564e 1280x960 1280 1843200",
        "helper ctrl ipu3-imgu_1 0x9819c1=0",
        "helper imgu 1 reqbufs output 4 1 0",
        "helper imgu 1 reqbufs output 0 1 0",
    ]


def _rgb_start_to_input(input_result=0):
    base = [
        "helper imgu 1 reqbufs input 4 4 0",
        "helper imgu 1 reqbufs parameters 4 1 0",
        "helper imgu 1 reqbufs 3a_stat 4 1 0",
        "helper imgu 1 reqbufs output 4 4 0",
        "helper imgu 1 reqbufs viewfinder 4 4 0",
        "helper imgu 1 streamon output waiting 4",
        "helper imgu 1 streamon output result 0",
        "helper imgu 1 streamon viewfinder waiting 3",
        "helper imgu 1 streamon viewfinder result 0",
        "helper imgu 1 streamon parameters waiting 2",
        "helper imgu 1 streamon parameters result 0",
        "helper imgu 1 streamon 3a_stat waiting 1",
        "helper imgu 1 streamon 3a_stat result 0",
        "helper imgu 1 streamon input waiting 0",
    ]
    if input_result == 0:
        base.append("helper imgu 1 start")
    else:
        base.append(f"helper stage imgu 1 1 node-start-failed input {input_result}")
    base.append(f"helper imgu 1 streamon input result {input_result}")
    return base


def _rgb_burst_window(controls=None):
    if controls is None:
        controls = [
            "helper ctrl ov5693_2-0036 0x980911=1",
            "helper ctrl ov5693_2-0036 0x9e0903=1",
            "helper ctrl ov5693_2-0036 0x980911=1976",
            "helper ctrl ov5693_2-0036 0x980911=1945",
            "helper ctrl ov5693_2-0036 0x9e0903=16",
        ]
    recs = [
        "kernel dma 0 frame 0 start",
        "kernel dma 0 frame 0 done slot 0 bytes 6469632",
        "kernel dma 0 frame 1 start",
        controls[0],
        "kernel dma 0 frame 1 done slot 1 bytes 6469632",
        "kernel dma 0 frame 2 start",
        controls[1],
        "kernel dma 0 frame 2 done slot 2 bytes 6469632",
        "kernel imgu 1 frame 1 out=1 vf=dummy stat=1",
        "kernel dma 0 frame 3 start",
        controls[2],
        "kernel dma 0 frame 3 done slot 3 bytes 6469632",
        "kernel imgu 1 frame 2 out=2 vf=dummy stat=2",
        "kernel dma 0 frame 4 start",
        controls[3],
        "kernel dma 0 frame 4 done slot 4 bytes 6469632",
        "kernel imgu 1 frame 3 out=3 vf=dummy stat=3",
        "kernel dma 0 frame 5 start",
        *controls[4:],
        "kernel dma 0 frame 5 done slot 5 bytes 6469632",
        "kernel imgu 1 frame 4 out=4 vf=dummy stat=4",
    ]
    return recs


def _rgb_normal_stop(gen=1, imgu_gen=None, cio2_gen=None, sp0="sp0-idle ok", imgu_terminal="0x555555", cio2_fault=None, cio2_terminal="0x1555"):
    ig = gen if imgu_gen is None else imgu_gen
    cg = gen if cio2_gen is None else cio2_gen
    recs = [
        "helper imgu 1 stop",
        f"helper stage imgu 1 {ig} stop-event ok",
        f"helper stage imgu 1 {ig} {sp0}",
        f"helper stage imgu 1 {ig} sp0-terminated ok",
        f"helper stage imgu 1 {ig} isp-idle ok",
        f"helper stage imgu 1 {ig} hw-cleanup ok",
        f"helper stage imgu 1 {ig} powerdown",
        f"helper stage imgu 1 {ig} subdev-stop ok",
    ]
    for node in ("output", "viewfinder", "parameters", "3a_stat", "input"):
        recs.extend((
            f"helper imgu 1 returned {node} 0 error",
            f"helper stage imgu 1 {ig} node-stop {node} returned 0",
        ))
        if node == "input":
            recs.append(f"helper stage imgu 1 {ig} terminal {imgu_terminal}")
        recs.append(f"helper imgu 1 streamoff {node} result 0")
    recs.extend((
        "helper sensor ov5693_2-0036 standby",
        f"helper stage cio2 0 {cg} sensor-stop returned",
        f"helper stage cio2 0 {cg} receiver-disable enter",
        f"helper stage cio2 0 {cg} receiver-readback ok",
    ))
    if cio2_fault:
        recs.append(f"helper fault {cio2_fault} fired")
        recs.append(f"helper stage cio2 0 {cg} dma-halt timeout")
    else:
        recs.append(f"helper stage cio2 0 {cg} dma-halt ok")
    recs.extend((
        f"helper stage cio2 0 {cg} all-port-abort frf=0x784,0x4,0x4,0x4 fopn=0x1010101",
        f"helper stage cio2 0 {cg} buffers-returned 3 error",
        f"helper stage cio2 0 {cg} pipeline-stop",
        f"helper stage cio2 0 {cg} terminal {cio2_terminal}",
        "helper imgu 1 reqbufs output 0 4 0",
        "helper imgu 1 reqbufs parameters 0 1 0",
        "helper imgu 1 reqbufs 3a_stat 0 1 0",
        "helper imgu 1 reqbufs viewfinder 0 4 0",
        "helper imgu 1 reqbufs input 0 4 0",
    ))
    return recs


def _rgb_link_resets():
    return [
        "supervisor link ov5693_2-0036:0 ipu3-csi2_0:0 0x0",
        "supervisor imgu 1 enable viewfinder 0",
        "supervisor link ipu3-imgu_1:3 ipu3-imgu_1_viewfinder:0 0x0",
        "supervisor imgu 1 enable 3a_stat 0",
        "supervisor link ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x0",
        "supervisor imgu 1 enable input 0",
        "supervisor link ipu3-imgu_1_input:0 ipu3-imgu_1:0 0x0",
        "supervisor imgu 1 enable parameters 0",
        "supervisor link ipu3-imgu_1_parameters:0 ipu3-imgu_1:1 0x0",
    ]


def _rgb_case_records(case):
    if case in ("rgb-burst", "rgb-env-scrubbed"):
        return (_rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(0)
                + ["helper sensor ov5693_2-0036 stream-on", "helper stage cio2 0 1 sensor-start ok"]
                + _rgb_burst_window() + _rgb_normal_stop() + _rgb_releases())
    if case == "rgb-twice":
        one = (_rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(0)
               + ["helper sensor ov5693_2-0036 stream-on", "helper stage cio2 0 1 sensor-start ok"]
               + _rgb_burst_window() + _rgb_normal_stop(gen=1) + _rgb_releases())
        two = (_rgb_prefix(discovery_only=True) + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(0)
               + ["helper sensor ov5693_2-0036 stream-on", "helper stage cio2 0 2 sensor-start ok"]
               + _rgb_burst_window() + _rgb_normal_stop(gen=2) + _rgb_releases())
        return one + _rgb_link_resets() + two
    if case == "rgb-cfg-unlisted-link":
        return _rgb_prefix() + _rgb_releases()
    if case == "rgb-cfg-imgu-fmt-refused":
        return (_rgb_prefix() + _rgb_configure_prefix() + ["helper imgu 1 fmt input refused"] + _rgb_releases())
    if case == "rgb-alloc-refused":
        return (_rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest()
                + ["helper imgu 1 reqbufs input 4 4 0"] + _rgb_releases())
    if case == "rgb-start-input-refused":
        recs = _rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(-22)
        recs.append("helper stage imgu 1 1 device-stop not-reached streaming=0")
        for node in ("output", "viewfinder", "parameters", "3a_stat"):
            recs.extend((
                f"helper imgu 1 returned {node} 0 error",
                f"helper stage imgu 1 1 node-stop {node} returned 0",
            ))
            if node == "3a_stat":
                recs.append("helper stage imgu 1 1 terminal 0x550000")
            recs.append(f"helper imgu 1 streamoff {node} result 0")
        recs.extend((
            "helper imgu 1 reqbufs output 0 4 0",
            "helper imgu 1 reqbufs parameters 0 1 0",
            "helper imgu 1 reqbufs 3a_stat 0 1 0",
            "helper imgu 1 reqbufs viewfinder 0 4 0",
            "helper imgu 1 reqbufs input 0 4 0",
        ))
        return recs + _rgb_releases()
    if case == "rgb-start-teardown-refused":
        recs = _rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(-22)
        recs.append("helper stage imgu 1 1 device-stop not-reached streaming=0")
        for node in ("output", "viewfinder", "parameters", "3a_stat"):
            recs.extend((
                f"helper imgu 1 returned {node} 0 error",
                f"helper stage imgu 1 1 node-stop {node} returned 0",
            ))
        recs.append("helper stage imgu 1 1 terminal 0x550000")
        return recs + _rgb_releases()
    if case == "rgb-imgu-css-start-fail":
        base = _rgb_start_to_input(0)
        base[base.index("helper imgu 1 start")] = "helper stage imgu 1 1 start-fail css -22"
        recs = (_rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + base
                + ["helper sensor ov5693_2-0036 stream-on", "helper stage cio2 0 1 sensor-start ok"]
                + [
                    "kernel dma 0 frame 0 start",
                    "kernel dma 0 frame 0 done slot 0 bytes 6469632",
                    "kernel dma 0 frame 1 start",
                    "helper ctrl ov5693_2-0036 0x980911=1",
                    "kernel dma 0 frame 1 done slot 1 bytes 6469632",
                    "kernel dma 0 frame 2 start",
                    "helper ctrl ov5693_2-0036 0x9e0903=1",
                    "kernel dma 0 frame 2 done slot 2 bytes 6469632",
                    "kernel dma 0 frame 3 start",
                    "kernel dma 0 frame 3 done slot 3 bytes 6469632",
                    "kernel dma 0 frame 4 start",
                    "kernel dma 0 frame 4 done slot 4 bytes 6469632",
                    "helper stage imgu 1 1 device-stop not-reached streaming=0",
                ])
        for node, count in (("output", 3), ("viewfinder", 0), ("parameters", 3), ("3a_stat", 3), ("input", 3)):
            recs.extend((
                f"helper imgu 1 returned {node} {count} error",
                f"helper stage imgu 1 1 node-stop {node} returned {count}",
            ))
            if node == "input":
                recs.append("helper stage imgu 1 1 terminal 0x554000")
            recs.append(f"helper imgu 1 streamoff {node} result 0")
        recs.extend((
            "helper sensor ov5693_2-0036 standby",
            "helper stage cio2 0 1 sensor-stop returned",
            "helper stage cio2 0 1 receiver-disable enter",
            "helper stage cio2 0 1 receiver-readback ok",
            "helper stage cio2 0 1 dma-halt ok",
            "helper stage cio2 0 1 all-port-abort frf=0x784,0x4,0x4,0x4 fopn=0x1010101",
            "helper stage cio2 0 1 buffers-returned 1 error",
            "helper stage cio2 0 1 pipeline-stop",
            "helper stage cio2 0 1 terminal 0x1555",
            "helper imgu 1 reqbufs output 0 4 0",
            "helper imgu 1 reqbufs parameters 0 1 0",
            "helper imgu 1 reqbufs 3a_stat 0 1 0",
            "helper imgu 1 reqbufs viewfinder 0 4 0",
            "helper imgu 1 reqbufs input 0 4 0",
        ))
        return recs + _rgb_releases()
    if case == "rgb-qbuf-sensor-start-fail":
        retry = [
            "helper fault sensor-start-fail fired",
            "helper sensor ov5693_2-0036 stream-on failed",
            "helper stage cio2 0 1 sensor-start error -5",
            "helper stage cio2 0 1 receiver-disable enter",
            "helper stage cio2 0 1 receiver-readback ok",
            "helper stage cio2 0 1 dma-halt ok",
            "helper stage cio2 0 1 all-port-abort frf=0x784,0x4,0x4,0x4 fopn=0x1010101",
            "helper stage cio2 0 1 pipeline-stop",
            "helper stage cio2 0 1 buffers-returned 1 queued",
            "helper stage cio2 0 1 terminal 0x1554",
            "helper sensor ov5693_2-0036 stream-on",
            "helper stage cio2 0 2 sensor-start ok",
        ]
        return (_rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(0)
                + retry + _rgb_burst_window() + _rgb_normal_stop(imgu_gen=1, cio2_gen=2) + _rgb_releases())
    if case == "rgb-ctrl-unlisted":
        recs = (_rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(0)
                + [
                    "helper sensor ov5693_2-0036 stream-on",
                    "helper stage cio2 0 1 sensor-start ok",
                    "kernel dma 0 frame 0 start",
                    "kernel dma 0 frame 0 done slot 0 bytes 6469632",
                    "helper imgu 1 stop",
                    "helper stage imgu 1 1 stop-event ok",
                    "helper stage imgu 1 1 sp0-idle ok",
                    "helper stage imgu 1 1 sp0-terminated ok",
                    "helper stage imgu 1 1 isp-idle ok",
                    "helper stage imgu 1 1 hw-cleanup ok",
                    "helper stage imgu 1 1 powerdown",
                    "helper stage imgu 1 1 subdev-stop ok",
                ])
        for node in ("output", "viewfinder", "parameters", "3a_stat", "input"):
            recs.extend((
                f"helper imgu 1 returned {node} 0 error",
                f"helper stage imgu 1 1 node-stop {node} returned 0",
            ))
        recs.extend((
            "helper stage imgu 1 1 terminal 0x555555",
            "helper sensor ov5693_2-0036 standby",
            "helper stage cio2 0 1 sensor-stop returned",
            "helper stage cio2 0 1 receiver-disable enter",
            "helper stage cio2 0 1 receiver-readback ok",
            "helper stage cio2 0 1 dma-halt ok",
            "helper stage cio2 0 1 all-port-abort frf=0x784,0x4,0x4,0x4 fopn=0x1010101",
            "helper stage cio2 0 1 buffers-returned 4 error",
            "helper stage cio2 0 1 pipeline-stop",
            "helper stage cio2 0 1 terminal 0x1555",
        ))
        return recs + _rgb_releases()
    if case == "rgb-imgu-stop-timeout":
        return (_rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(0)
                + ["helper sensor ov5693_2-0036 stream-on", "helper stage cio2 0 1 sensor-start ok"]
                + _rgb_burst_window()
                + _rgb_normal_stop(sp0="sp0-idle timeout", imgu_terminal="0x555559") + _rgb_releases())
    if case == "rgb-front-halt-never":
        return (_rgb_prefix() + _rgb_configure_prefix() + _rgb_configure_rest() + _rgb_start_to_input(0)
                + ["helper sensor ov5693_2-0036 stream-on", "helper stage cio2 0 1 sensor-start ok"]
                + _rgb_burst_window()
                + _rgb_normal_stop(cio2_fault="dma-halt-never", cio2_terminal="0x1595") + _rgb_releases())
    raise AssertionError(case)


class RgbContractTests(unittest.TestCase):
    def test_front_contract_lists_phased_effects_and_parses_in_cpp(self):
        text = (rd.HERE / "contract" / "front.contract").read_text()
        effects = [l for l in text.splitlines() if l.startswith("effect ")]
        phases = {p: [e for e in effects if e.startswith(f"effect {p} ")] for p in ("configure", "start", "stop")}
        discovery = [e for e in effects if not any(e.startswith(f"effect {p} ") for p in ("configure", "start", "stop"))]
        self.assertEqual(len(discovery), 7)
        self.assertEqual(len(phases["configure"]), 22)
        self.assertEqual(len(phases["start"]), 29)
        self.assertEqual(len(phases["stop"]), 13)
        self.assertIn("effect start ctrl ov5693_2-0036 0x980911=0", phases["start"])
        self.assertIn("effect start ctrl ov5693_2-0036 0x9e0903=0", phases["start"])
        guard = subprocess.run(("pgrep", "-f", "(^|/)qemu-system-x86_64( |$)"), capture_output=True, text=True,
                               timeout=10)
        if guard.returncode != 1:
            self.skipTest("QEMU VM running on host")
        cpp = r"""
#include <cstdio>
#include "lab_contract.h"
int main() {
    auto r = book2lab::parse_contract(%s);
    if (!r) return 2;
    std::printf("%%zu %%zu\n", r->effects.size(), book2lab::driver_records(*r).size());
    return 0;
}
""" % ('R"CONTRACT(' + text + ')CONTRACT"')
        with tempfile.TemporaryDirectory(dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as temp:
            src, binp = Path(temp) / "check.cpp", Path(temp) / "check"
            src.write_text(cpp)
            build = subprocess.run(
                ("g++", "-std=c++20", "-D_GNU_SOURCE", "-DBOOK2_LAB_EVIDENCE", "-Wall", "-Wextra", "-Werror", "-O1",
                 *uapi_flags(), "-I", str(rd.HERE / "lab"), str(src), str(rd.HERE / "lab" / "lab_contract.cpp"),
                 "-o", str(binp)),
                capture_output=True, text=True, timeout=60)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run((str(binp),), capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout.split(), ["71", "10"])

    def test_rgb_sections_cover_all_thirteen_cases_and_parse(self):
        for case in rd.RGB_CASES:
            lines = vs.expected_rgb(case)
            self.assertTrue(lines, case)
        for bad in ("stream-ir", "imgu-pipe", "no-such-case"):
            with self.assertRaises(ValueError, msg=bad):
                vs.expected_rgb(bad)

    def test_rgb_effect_contracts_accept_each_case_and_reject_mutations(self):
        for case in rd.RGB_CASES:
            recs = _rgb_case_records(case)
            vs.check_rgb_effects(case, recs)

        burst = _rgb_case_records("rgb-burst")
        with self.assertRaisesRegex(ValueError, "role|unexpected process"):
            vs.check_rgb_effects("rgb-burst", burst[:4] + ["launcher open /dev/null"] + burst[4:])
        with self.assertRaisesRegex(ValueError, "unexpected|record"):
            idx = burst.index("helper imgu 1 stop")
            vs.check_rgb_effects("rgb-burst", burst[:idx] + burst[idx + 1:])
        with self.assertRaisesRegex(ValueError, "trailing|release"):
            vs.check_rgb_effects("rgb-burst", burst + ["helper ctrl ipu3-imgu_1 0x9819c1=0"])
        with self.assertRaisesRegex(ValueError, "ctrl"):
            bad = swap(burst, "helper ctrl ov5693_2-0036 0x980911=1976", "helper ctrl ov5693_2-0036 0x980911=1977")
            vs.check_rgb_effects("rgb-burst", bad)
        with self.assertRaisesRegex(ValueError, "ctrl"):
            bad = swap(burst, "helper ctrl ov5693_2-0036 0x9e0903=16", "helper ctrl ov5693_2-0036 0x9e0903=128")
            vs.check_rgb_effects("rgb-burst", bad)
        with self.assertRaisesRegex(ValueError, "ctrl"):
            bad = swap(burst, "helper ctrl ov5693_2-0036 0x980911=1976", "helper ctrl ov5693_2-0036 0x9f0903=1")
            vs.check_rgb_effects("rgb-burst", bad)
        for missing in ("helper ctrl ov5693_2-0036 0x980911=1", "helper ctrl ov5693_2-0036 0x9e0903=1"):
            with self.assertRaisesRegex(ValueError, "ctrl|0x9"):
                vs.check_rgb_effects("rgb-burst", without(burst, missing))
        with self.assertRaisesRegex(ValueError, "imgu"):
            vs.check_rgb_effects("rgb-burst", without(burst, "kernel imgu 1 frame 4 out=4 vf=dummy stat=4"))
        with self.assertRaisesRegex(ValueError, "imgu"):
            bad = swap(burst, "kernel imgu 1 frame 3 out=3 vf=dummy stat=3", "kernel imgu 1 frame 4 out=3 vf=dummy stat=3")
            vs.check_rgb_effects("rgb-burst", bad)
        with self.assertRaisesRegex(ValueError, "imgu|role|claimed"):
            bad = swap(burst, "kernel imgu 1 frame 1 out=1 vf=dummy stat=1", "helper imgu 1 frame 1 out=1 vf=dummy stat=1")
            vs.check_rgb_effects("rgb-burst", bad)

        twice = _rgb_case_records("rgb-twice")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            vs.check_rgb_effects("rgb-twice", without(twice, "supervisor link ov5693_2-0036:0 ipu3-csi2_0:0 0x0"))

        for case, bad_line in (
            ("rgb-cfg-imgu-fmt-refused", "helper imgu 1 fmt input refused"),
            ("rgb-start-input-refused", "helper stage imgu 1 1 terminal 0x550000"),
            ("rgb-imgu-css-start-fail", "helper stage imgu 1 1 start-fail css -22"),
            ("rgb-qbuf-sensor-start-fail", "helper stage cio2 0 1 terminal 0x1554"),
            ("rgb-imgu-stop-timeout", "helper stage imgu 1 1 sp0-idle timeout"),
            ("rgb-front-halt-never", "helper fault dma-halt-never fired"),
        ):
            recs = _rgb_case_records(case)
            with self.assertRaises(ValueError, msg=case):
                vs.check_rgb_effects(case, without(recs, bad_line))

        for close_case in ("rgb-start-teardown-refused", "rgb-ctrl-unlisted"):
            recs = _rgb_case_records(close_case)
            idx = len(recs) - 9
            with self.assertRaisesRegex(ValueError, "streamoff|close-stop|unexpected"):
                vs.check_rgb_effects(close_case, recs[:idx] + ["helper imgu 1 streamoff output result 0"] + recs[idx:])
            with self.assertRaisesRegex(ValueError, "release"):
                vs.check_rgb_effects(close_case, without(recs, "helper release ipu3-cio2_0"))

        interleaved = _rgb_case_records("rgb-ctrl-unlisted")
        interleaved = without(interleaved, "helper release ipu3-cio2_0")
        interleaved.insert(interleaved.index("helper sensor ov5693_2-0036 standby"), "helper release ipu3-cio2_0")
        interleaved = without(interleaved, "helper release ipu3-imgu_1_output")
        interleaved.insert(interleaved.index("helper imgu 1 returned output 0 error"), "helper release ipu3-imgu_1_output")
        vs.check_rgb_effects("rgb-ctrl-unlisted", interleaved)

    def test_task8_build4_receipts_match_rgb_contracts(self):
        trace_dir = Path("/mnt/archledger-gp/artifacts/irlume/2026-12-04-1379-stage-b/task8-trace-4/cases")
        if not trace_dir.is_dir():
            self.skipTest(f"no build-4 trace receipts at {trace_dir}")
        cases = (
            "rgb-burst", "rgb-twice", "rgb-env-scrubbed", "rgb-cfg-imgu-fmt-refused",
            "rgb-start-input-refused", "rgb-imgu-css-start-fail", "rgb-qbuf-sensor-start-fail",
            "rgb-imgu-stop-timeout", "rgb-front-halt-never",
        )
        for case in cases:
            vlines = (trace_dir / case / "verified.txt").read_text().splitlines()
            records = []
            for line in vlines:
                if line.startswith("EFFECT "):
                    parts = line.split(" ", 4)
                    role = "helper" if parts[3] == "other" else parts[3]
                    records.append(f"{role} {parts[4]}")
            vs.check_rgb_effects(case, records)


if __name__ == "__main__":
    unittest.main()

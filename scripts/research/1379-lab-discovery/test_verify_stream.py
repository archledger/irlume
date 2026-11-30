import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import run_discovery as rd
import verify_stream as vs


NONCE = "0123456789abcdef0123456789abcdef"
IR = "ov7251_4-0060"
BYTES = 399360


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
    """The expectation's exact lines as records of instance 1, with DMA where its rule line stands."""
    out = []
    for line in vs.expected_stream(case):
        if line.startswith("rule "):
            out += dma
        else:
            out.append("1 " + line)
    return out


def serial(case, effects, events=None, nonce=NONCE, dropped=0):
    events = vs.STREAM_CASES[case].events if events is None else events
    prefix = f"{rd.PROTOCOL} {nonce} "
    lines = ["[    0.000000] Linux version 7.3.5 (guest)",
             "[    0.343733] rcu: \tRCU lockdep checking is enabled."]
    lines += [prefix + event for event in events]
    lines += [prefix + f"EFFECT {seq} {effect}" for seq, effect in enumerate(effects, 1)]
    lines.append(prefix + f"EFFECTS_END {len(effects)} dropped={dropped}")
    return "\n".join(lines) + "\n"


def stream_ir(dma=None, **kwargs):
    return serial("stream-ir", records("stream-ir", frames() if dma is None else dma), **kwargs)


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
        # The stream expectation itself names no other process and no process frame record.
        for case in vs.STREAM_CASES:
            for line in vs.expected_stream(case):
                role = line.split(" ", 1)[0]
                self.assertIn(role, ("rule", "worker", "supervisor", "kernel"), line)
                if role in ("worker", "supervisor"):
                    self.assertNotRegex(line, r"^\S+ (dma|fault) ", line)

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

    def test_the_fault_before_frame_1_fails_empty_entry(self):
        good = records("empty-entry", empty_entry_dma())
        fault = "1 kernel fault dma-empty-entry fired"
        early = [r for r in good if r != fault]
        early.insert(early.index("1 kernel dma 1 frame 1 start"), fault)
        with self.assertRaisesRegex(ValueError, "unexpected effect records"):
            vs.check_stream(serial("empty-entry", early), NONCE, "empty-entry", 0)
        vs.check_stream(serial("empty-entry", good), NONCE, "empty-entry", 0)

    def test_the_shared_receipts_still_verify(self):
        share = Path("/mnt/archledger-gp/artifacts/irlume/2026-11-30-1379-rung2-stage-a/task-5/cases")
        if not share.is_dir():
            self.skipTest(f"no shared receipts at {share}")
        for case in vs.STREAM_CASES:
            first = [line for line in (share / case / "verified.txt").read_text().splitlines()
                     if re.fullmatch(r"[0-9a-f]{32} " + re.escape(case), line)]
            self.assertEqual(len(first), 1, case)
            nonce = first[0].split(" ")[0]
            vs.check_stream(rd.read_serial(share / case / "serial.log"), nonce, case, 0)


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
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as temp:
            source, binary = Path(temp) / "harness.cpp", Path(temp) / "harness"
            source.write_text(HARNESS)
            build = subprocess.run(
                ("g++", "-std=c++20", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-O1",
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

    def test_each_case_bounds_its_events(self):
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        cases = {name: worker.split(f"std::string {name}()", 1)[1].split("\n}\n", 1)[0]
                 for name in ("stream_ir", "empty_entry")}
        self.assertIn("Capture c(5);", cases["stream_ir"])
        self.assertIn("Capture c(4);", cases["empty_entry"])
        # Both drains, in each dequeue and after the last, add to that one capture.
        self.assertEqual(worker.count("drain_events(r, c);"), 4)


if __name__ == "__main__":
    unittest.main()

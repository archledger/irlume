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
    """The expectation's exact lines as records of instance 1, with DMA where its rule line stands.

    DMA is one port's records, or a dict of each port's records for a case with a rule per port."""
    out = []
    for line in vs.expected_stream(case):
        if line.startswith("rule "):
            out += dma.get(vs.parse_rule(line).port, []) if isinstance(dma, dict) else dma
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
        # the stop, an s_stream) is written in the worker's ioctl, so it is the worker's, and the
        # supervisor never writes one.
        at_a_call = ("dma-halt-late", "dma-halt-never", "receiver-disable-stuck", "sensor-start-fail",
                     "sensor-stop-fail")
        for case in vs.STREAM_CASES:
            for line in vs.expected_stream(case):
                role = line.split(" ", 1)[0]
                self.assertIn(role, ("rule", "worker", "supervisor", "kernel"), line)
                if role in ("worker", "supervisor"):
                    self.assertNotRegex(line, r"^\S+ dma ", line)
                if fault := re.fullmatch(r"(\S+) fault (\S+) fired", line):
                    self.assertEqual(fault[1], "worker" if fault[2] in at_a_call else "kernel", line)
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
        # The worker runs every case of the table, and the expectation has a section for each.
        worker = (rd.HERE / "guest" / "stream_worker.cpp").read_text()
        for name in vs.STREAM_CASES:
            self.assertIn(f'name == "{name}"', worker)
            self.assertTrue(vs.expected_stream(name), name)

    def test_the_shared_receipts_still_verify(self):
        # Every stream case's receipt of Task 7, the first with the stage records, and, once on the share,
        # every stream case's receipt of Task 8, which adds the stop faults, and of Task 9, which adds the
        # frame faults. The receipts of Tasks 5 and 6 predate the stage records and no longer meet the contract.
        artifacts = Path("/mnt/archledger-gp/artifacts/irlume/2026-11-30-1379-rung2-stage-a")
        if not (artifacts / "task-7" / "cases").is_dir():
            self.skipTest(f"no shared receipts at {artifacts / 'task-7'}")
        task_7 = ("stream-ir", "empty-entry", "stream-front", "try-fmt", "link-validate", "shared-channel")
        task_8 = task_7 + ("halt-late", "halt-never", "receiver-stuck", "sensor-start-fail", "sensor-stop-fail")
        runs = [(artifacts / "task-7" / "cases", task_7)]
        if (artifacts / "task-8" / "cases").is_dir():
            runs.append((artifacts / "task-8" / "cases", task_8))
        if (artifacts / "task-9" / "cases").is_dir():
            runs.append((artifacts / "task-9" / "cases",
                         tuple(c for c in vs.STREAM_CASES if (artifacts / "task-9" / "cases" / c).is_dir())))
        for share, cases in runs:
            for case in cases:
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


if __name__ == "__main__":
    unittest.main()
